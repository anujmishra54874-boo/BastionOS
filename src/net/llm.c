#include <bastion/net.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/sec.h>
#include <bastion/crypto.h>
#include <bastion/string.h>

static llm_config_t g_cfg;
static char g_api_key[128]; /* In-memory session key only — never written to disk */

const char *llm_mode_name(llm_mode_t mode) {
    switch (mode) {
        case LLM_MODE_BRIDGE: return "bridge (Gemini/Groq/OpenRouter/Ollama)";
        case LLM_MODE_OLLAMA: return "ollama (local offline HTTP)";
        case LLM_MODE_OPENAI: return "openai-compat (LM Studio/llama.cpp)";
        case LLM_MODE_CUSTOM: return "custom";
        default:              return "unknown";
    }
}

void llm_set_mode(llm_mode_t mode) {
    g_cfg.mode = mode;
    g_cfg.ip = ip_parse("10.0.2.2");
    strlcpy(g_cfg.host, "10.0.2.2", sizeof(g_cfg.host));
    switch (mode) {
        case LLM_MODE_BRIDGE:
            g_cfg.port = 11435;
            strlcpy(g_cfg.path, "/ask", sizeof(g_cfg.path));
            strlcpy(g_cfg.model, "auto-free", sizeof(g_cfg.model));
            break;
        case LLM_MODE_OLLAMA:
            g_cfg.port = 11434;
            strlcpy(g_cfg.path, "/api/generate", sizeof(g_cfg.path));
            strlcpy(g_cfg.model, "llama3.2", sizeof(g_cfg.model));
            break;
        case LLM_MODE_OPENAI:
            g_cfg.port = 1234;
            strlcpy(g_cfg.path, "/v1/chat/completions", sizeof(g_cfg.path));
            strlcpy(g_cfg.model, "local-model", sizeof(g_cfg.model));
            break;
        default:
            break;
    }
}

void llm_init(void) {
    memset(&g_cfg, 0, sizeof(g_cfg));
    memset(g_api_key, 0, sizeof(g_api_key));
    llm_set_mode(LLM_MODE_BRIDGE);
}

void llm_set_custom(uint32_t ip, const char *host, uint16_t port, const char *path, const char *model) {
    g_cfg.mode = LLM_MODE_CUSTOM;
    g_cfg.ip = ip;
    strlcpy(g_cfg.host, host ? host : "10.0.2.2", sizeof(g_cfg.host));
    g_cfg.port = port;
    strlcpy(g_cfg.path, path && path[0] ? path : "/ask", sizeof(g_cfg.path));
    if (model && model[0]) strlcpy(g_cfg.model, model, sizeof(g_cfg.model));
}

void llm_set_model(const char *model) {
    if (model && model[0]) strlcpy(g_cfg.model, model, sizeof(g_cfg.model));
}

void llm_set_api_key(const char *key) {
    secure_zero(g_api_key, sizeof(g_api_key));
    if (key && key[0]) {
        strlcpy(g_api_key, key, sizeof(g_api_key));
        g_cfg.has_key = true;
    } else {
        g_cfg.has_key = false;
    }
}

void llm_clear_api_key(void) {
    secure_zero(g_api_key, sizeof(g_api_key));
    g_cfg.has_key = false;
}

void llm_get_status(llm_config_t *out) {
    if (out) *out = g_cfg;
}

/* Safe JSON string escaping (immune to quote/backslash/control injection) */
static size_t json_escape(const char *src, char *dst, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; src[i] && o + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (o + 3 >= cap) break;
            dst[o++] = '\\';
            dst[o++] = (char)c;
        } else if (c == '\n') {
            if (o + 3 >= cap) break;
            dst[o++] = '\\'; dst[o++] = 'n';
        } else if (c == '\r') {
            if (o + 3 >= cap) break;
            dst[o++] = '\\'; dst[o++] = 'r';
        } else if (c == '\t') {
            if (o + 3 >= cap) break;
            dst[o++] = '\\'; dst[o++] = 't';
        } else if (c >= 0x20 && c < 0x7F) {
            dst[o++] = (char)c;
        }
    }
    if (cap > 0) dst[o < cap ? o : cap - 1] = '\0';
    return o;
}

/* Extract and unescape string value for a given JSON key */
static bool json_extract_string(const char *json, const char *key, char *out, size_t cap) {
    char pat[36];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL) {
        p += strlen(pat);
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != ':') continue;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != '"') continue;
        p++; /* skip opening quote */

        size_t o = 0;
        while (*p && *p != '"' && o + 1 < cap) {
            if (*p == '\\' && p[1]) {
                p++;
                switch (*p) {
                    case '"':  out[o++] = '"';  break;
                    case '\\': out[o++] = '\\'; break;
                    case '/':  out[o++] = '/';  break;
                    case 'n':  out[o++] = '\n'; break;
                    case 'r':  break;
                    case 't':  out[o++] = ' ';  break;
                    case 'u':
                        /* Skip \uXXXX escape cleanly (replace non-ASCII with '?') */
                        if (p[1] && p[2] && p[3] && p[4]) {
                            p += 4;
                            out[o++] = ' ';
                        }
                        break;
                    default: out[o++] = *p; break;
                }
                p++;
            } else {
                unsigned char c = (unsigned char)*p++;
                out[o++] = (c >= 0x20 && c < 0x7F) ? (char)c : ' ';
            }
        }
        out[o] = '\0';
        return true;
    }
    return false;
}

static bool extract_llm_reply(const char *body, char *out, size_t cap) {
    /* Priority order covers Bastion Bridge, Gemini Interactions, Ollama, and OpenAI */
    if (json_extract_string(body, "reply", out, cap)) return true;
    if (json_extract_string(body, "output_text", out, cap)) return true;
    if (json_extract_string(body, "response", out, cap)) return true;
    if (json_extract_string(body, "content", out, cap)) return true;
    if (json_extract_string(body, "text", out, cap)) return true;
    return false;
}

static void build_sys_context(char *buf, size_t cap) {
    pmm_stats_t ps;
    pmm_get_stats(&ps);
    uint64_t fwa = 0, fwd = 0;
    fw_get_stats(&fwa, &fwd);
    uint64_t checked = 0, bad = 0;
    bool audit_ok = audit_verify_chain(&checked, &bad);
    int score = sec_hardening_report(false);
    snprintf(buf, cap,
             "You are Bastion AI inside BastionOS v%s (from-scratch x86_64 cybersecurity OS, zero Linux code). "
             "Live status: score=%d/100, firewall=%s(dropped=%llu), ids=%s(alerts=%d), audit=%s, ram_used=%lluMB/%lluMB. "
             "Reply concisely in plain, friendly English.",
             BASTION_VERSION_STR, score,
             fw_is_enabled() ? "ON" : "OFF", (unsigned long long)fwd,
             ids_is_enabled() ? "ON" : "OFF", ids_alert_count(),
             audit_ok ? "VALID" : "TAMPERED",
             (unsigned long long)(ps.used_frames * 4 / 1024),
             (unsigned long long)(ps.total_bytes / (1024 * 1024)));
}

int llm_ask(const char *prompt, bool include_sys_ctx, char *reply_out, size_t reply_cap) {
    if (!prompt || !prompt[0] || !reply_out || reply_cap < 16) return -EINVAL;

    uint32_t ip = g_cfg.ip;
    if (!ip && !dns_resolve(g_cfg.host, &ip, 2000)) {
        strlcpy(g_cfg.last_error, "DNS lookup failed", sizeof(g_cfg.last_error));
        g_cfg.last_ok = false;
        return -ENOENT;
    }

    char esc_prompt[768];
    char sys_raw[384];
    char esc_sys[512];
    json_escape(prompt, esc_prompt, sizeof(esc_prompt));
    if (include_sys_ctx) {
        build_sys_context(sys_raw, sizeof(sys_raw));
    } else {
        strlcpy(sys_raw, "You are Bastion AI, a helpful and friendly cybersecurity assistant inside BastionOS.", sizeof(sys_raw));
    }
    json_escape(sys_raw, esc_sys, sizeof(esc_sys));

    char *body = (char *)kmalloc(2048);
    char *resp = (char *)kmalloc(8192);
    if (!body || !resp) {
        if (body) kfree(body);
        if (resp) kfree(resp);
        return -ENOMEM;
    }

    if (g_cfg.mode == LLM_MODE_OLLAMA) {
        snprintf(body, 2048,
                 "{\"model\":\"%s\",\"system\":\"%s\",\"prompt\":\"%s\",\"stream\":false}",
                 g_cfg.model, esc_sys, esc_prompt);
    } else if (g_cfg.mode == LLM_MODE_OPENAI) {
        snprintf(body, 2048,
                 "{\"model\":\"%s\",\"messages\":[{\"role\":\"system\",\"content\":\"%s\"},{\"role\":\"user\",\"content\":\"%s\"}],\"stream\":false}",
                 g_cfg.model, esc_sys, esc_prompt);
    } else {
        /* Bastion AI Bridge / Custom simple JSON format */
        snprintf(body, 2048,
                 "{\"model\":\"%s\",\"system\":\"%s\",\"prompt\":\"%s\"}",
                 g_cfg.model, esc_sys, esc_prompt);
    }

    g_cfg.total_requests++;
    uint64_t t0 = pit_uptime_ms();
    int n = http_post_json(ip, g_cfg.host, g_cfg.port, g_cfg.path,
                           g_cfg.has_key ? g_api_key : NULL,
                           body, resp, 8192, 6000);
    g_cfg.last_latency_ms = (uint32_t)(pit_uptime_ms() - t0);
    kfree(body);

    if (n <= 0) {
        g_cfg.last_ok = false;
        snprintf(g_cfg.last_error, sizeof(g_cfg.last_error), "unreachable (%d)", n);
        kfree(resp);
        return (n < 0) ? n : -EIO;
    }

    /* Separate HTTP headers from JSON body */
    const char *json = strstr(resp, "\r\n\r\n");
    json = json ? (json + 4) : resp;

    /* Check HTTP error code quickly */
    if (strncmp(resp, "HTTP/1.", 7) == 0 && (strstr(resp, " 4") == resp + 8 || strstr(resp, " 5") == resp + 8)) {
        g_cfg.last_ok = false;
        strlcpy(g_cfg.last_error, "HTTP API error", sizeof(g_cfg.last_error));
        if (!json_extract_string(json, "error", reply_out, reply_cap) &&
            !json_extract_string(json, "message", reply_out, reply_cap)) {
            strlcpy(reply_out, "AI provider returned an HTTP error.", reply_cap);
        }
        kfree(resp);
        return -EIO;
    }

    bool parsed = extract_llm_reply(json, reply_out, reply_cap);
    kfree(resp);
    if (!parsed) {
        g_cfg.last_ok = false;
        strlcpy(g_cfg.last_error, "bad JSON reply", sizeof(g_cfg.last_error));
        strlcpy(reply_out, "Could not parse JSON reply from AI endpoint.", reply_cap);
        return -EINVAL;
    }

    g_cfg.last_ok = true;
    g_cfg.last_error[0] = '\0';
    return (int)strlen(reply_out);
}

bool llm_selftest(bool verbose) {
    char esc[128];
    json_escape("Hello \"Bastion\"\nLine2\\end", esc, sizeof(esc));
    bool ok1 = (strcmp(esc, "Hello \\\"Bastion\\\"\\nLine2\\\\end") == 0);

    char out[128];
    const char *sample_oai = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"Safe & sound!\\nOK\"}}]}";
    bool ok2 = extract_llm_reply(sample_oai, out, sizeof(out)) &&
               strcmp(out, "Safe & sound!\nOK") == 0;

    const char *sample_br = "{\"provider\":\"gemini-free\",\"reply\":\"Firewall is ON.\"}";
    bool ok3 = extract_llm_reply(sample_br, out, sizeof(out)) &&
               strcmp(out, "Firewall is ON.") == 0;

    bool ok = ok1 && ok2 && ok3;
    if (verbose) kprintf("  [%s] LLM JSON Escape & Multi-Provider Parser\n", ok ? "PASS" : "FAIL");
    return ok;
}

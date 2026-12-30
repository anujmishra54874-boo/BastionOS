# BastionOS Free LLM API Integration (`v2.1.0`)

BastionOS includes a **100% from-scratch HTTP POST + JSON LLM client** (`src/net/llm.c`) powering both the **Bastion AI Assistant** desktop app and the `ai` CLI command.

## Zero-Key-Leak Design
Because BastionOS runs inside QEMU / bare metal without in-kernel TLS 1.3 yet, cloud HTTPS API keys **never enter the OS image or GitHub repository**. Instead, run the tiny zero-dependency bridge script on your PC:

```bash
python3 tools/bastion_ai_bridge.py
```

The bridge listens strictly on `127.0.0.1:11435` (reachable from BastionOS inside QEMU at `10.0.2.2:11435`) and uses a **free-first cascade** with automatic HTTP 429 cooldown and optional paid-credit fallback strictly as a last resort:

| Tier | Priority | Provider | Env Var | Default Model | Cost |
|---|---|---|---|---|---|
| **Tier 1 (Free)** | 1 | **Google Gemini Free API** | `GEMINI_API_KEY` | `gemini-3.6-flash` (Interactions API) | Free tier |
| **Tier 1 (Free)** | 2 | **Groq Free Tier** | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | Free tier |
| **Tier 1 (Free)** | 3 | **OpenRouter Free** | `OPENROUTER_API_KEY` | `meta-llama/llama-3.3-70b-instruct:free` | Free tier |
| **Tier 2 (Free)** | 4 | **Ollama Local** | *(none needed)* | `llama3.2` (`http://127.0.0.1:11434`) | 100% free & offline |
| **Tier 3 (Fallback)** | 5 | **Gemini Paid/Credit** | `GEMINI_PAID_API_KEY` | `gemini-3.6-flash` (`GEMINI_PAID_MODEL`) | Credits only if free exhausted |
| **Tier 3 (Fallback)** | 6 | **OpenAI Paid/Credit** | `OPENAI_API_KEY` | `gpt-4o-mini` (`OPENAI_MODEL`) | Credits only if free exhausted |
| **Tier 3 (Fallback)** | 7 | **OpenRouter Paid/Credit** | `OPENROUTER_PAID_KEY` | `openai/gpt-4o-mini` (`OPENROUTER_PAID_MODEL`) | Credits only if free exhausted |
| **Tier 4 (Always)** | 8 | **Offline Helper** | *(none needed)* | Built-in security tips | Always works |

> Set `BASTION_ALLOW_PAID_FALLBACK=0` to strictly disable Tier 3 paid/credit fallback even if a paid key is present in your environment.
> When a free provider returns HTTP `429` (quota / rate limit), the bridge puts it on a 60-second cooldown (`BASTION_COOLDOWN_SEC`), tries the next free provider, then local Ollama, and only touches paid credits if every free tier is unavailable.

## Using It Directly in BastionOS
### Desktop GUI
1. Click **AI Chat** on the desktop (or **Start → Bastion AI Assistant**).
2. Click **Am I safe?**, **Firewall tips**, **Password tips**, or **What is IDS?** — or type any question and press **Enter** / **Send**.
3. Switch modes anytime: **Bridge**, **Ollama**, or **OpenAI**.

### CLI (`BastionSH`)
```text
ai status
ai explain
ai How do I spot ARP spoofing?
ai mode ollama
ai model llama3.2
ai config 10.0.2.2 1234 /v1/chat/completions local-model
ai key <optional-session-key>   # stored in volatile RAM only
ai key clear                    # zeroed via secure_zero()
```

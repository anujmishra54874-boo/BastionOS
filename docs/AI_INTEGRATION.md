# BastionOS Free LLM API Integration (`v2.1.0`)

BastionOS includes a **100% from-scratch HTTP POST + JSON LLM client** (`src/net/llm.c`) powering both the **Bastion AI Assistant** desktop app and the `ai` CLI command.

## Zero-Key-Leak Design
Because BastionOS runs inside QEMU / bare metal without in-kernel TLS 1.3 yet, cloud HTTPS API keys **never enter the OS image or GitHub repository**. Instead, run the tiny zero-dependency bridge script on your PC:

```bash
python3 tools/bastion_ai_bridge.py
```

The bridge listens strictly on `127.0.0.1:11435` (reachable from BastionOS inside QEMU at `10.0.2.2:11435`) and forwards prompts over HTTPS to your chosen free provider:

| Priority | Provider | Env Var | Model | Cost |
|---|---|---|---|---|
| 1 | **Google Gemini Free API** | `GEMINI_API_KEY` | `gemini-3.6-flash` (Interactions API) | Free tier |
| 2 | **Groq Free Tier** | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | Free tier |
| 3 | **OpenRouter Free** | `OPENROUTER_API_KEY` | `meta-llama/llama-3.3-70b-instruct:free` | Free tier |
| 4 | **Ollama Local** | *(none needed)* | `llama3.2` (`http://127.0.0.1:11434`) | 100% free & offline |
| 5 | **Offline Helper** | *(none needed)* | Built-in security tips | Always works |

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

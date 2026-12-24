# PromptShield

PromptShield is a hybrid LLM security middleware (firewall) prototype built with Python and Streamlit. It inspects user prompts before they reach a target language model using a two-layer defense-in-depth architecture.

## Architecture

1. **Layer 1 — Deterministic Filtering (`scanner.py`):**
   - **PII Redaction:** Detects and masks API keys (`sk-...`), email addresses, Turkish phone numbers, and 11-digit national ID numbers before any further processing.
   - **Normalized Regex Matching:** Converts Turkish characters to ASCII equivalents (`çğıöşü` -> `cgiosu`) and catches known instruction-override, role-hijacking, and unauthorized data extraction patterns with zero latency.

2. **Layer 2 — Semantic Analysis (LLM-as-a-Judge):**
   - Sends the **already-sanitized** prompt (so raw PII never leaves the firewall) to `gemini-3.5-flash-lite` via the `google-genai` SDK.
   - Evaluates the actual intent of the message to detect paraphrased prompt injections, role hijacking, and social engineering attacks that bypass keyword rules.

## Setup

1. Clone the repository and enter the project directory:
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/PromptShield.git
   cd PromptShield
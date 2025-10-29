import os, requests
OPENAI_KEY = os.getenv("OPENAI_API_KEY")

SYSTEM_PROMPT = "You are a SOC assistant. Explain incidents concisely and propose remediation playbooks in JSON with keys 'action' and 'reason'."

def ask_openai(user_question, context_text=""):
    if not OPENAI_KEY:
        return {"error": "OPENAI_KEY not set"}
    url = "https://api.openai.com/v1/chat/completions"
    headers = {"Authorization": f"Bearer {OPENAI_KEY}"}
    payload = {
        "model": "gpt-4o-mini",
        "messages": [
            {"role":"system","content":SYSTEM_PROMPT},
            {"role":"user","content": f"{user_question}\nContext:\n{context_text}"}
        ],
        "max_tokens": 600
    }
    try:
        r = requests.post(url, json=payload, headers=headers, timeout=20)
    except Exception as e:
        return {"error": str(e)}
    return r.json()

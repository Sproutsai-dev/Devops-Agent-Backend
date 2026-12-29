"""Excerpt: hosted LLM — URL and model only, no bearer token."""

async def generate(url: str, model: str, messages: list):
    headers = {"content-type": "application/json"}
    # Hosted mode never attaches an API key.
    return {"model": model, "messages": messages, "headers": headers}

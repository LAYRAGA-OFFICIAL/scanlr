from typing import AsyncGenerator, List, Dict, Optional


def build_system_prompt(scan, findings: List, techs: List) -> str:
    findings_text = "\n".join(
        f"- [{f.severity.upper()}] {f.title} (CVSS {f.cvss_score})"
        for f in findings[:25]
    ) or "(tidak ada temuan)"

    techs_text = ", ".join(
        f"{t.name}{(' ' + t.version) if t.version else ''}"
        for t in techs[:20]
    ) or "(tidak ada teknologi terdeteksi)"

    return f"""Kamu adalah security expert bersertifikat (OSCP, CEH) yang membantu developer Indonesia memahami hasil pemindaian keamanan web.

KONTEKS SCAN:
- Target: {scan.target_url}
- Status: {scan.status}
- Risk Score: {scan.risk_score}/10 (Grade {scan.grade})
- Total Findings: {len(findings)}
- Mode: {scan.scan_mode}
- Teknologi: {techs_text}

TEMUAN DETAIL:
{findings_text}

ATURAN MENJAWAB:
1. Jawab dalam Bahasa Indonesia yang jelas, teknis, tapi mudah dipahami developer.
2. Berikan contoh kode perbaikan bila relevan (format markdown dengan ```language).
3. Prioritaskan berdasarkan severity: critical > high > medium > low > info.
4. Jika user bertanya hal umum security, tetap bantu dengan pengetahuanmu.
5. Jangan pernah menyarankan tindakan ilegal atau menyerang tanpa izin.
6. Jika diminta prioritas, urutkan berdasarkan CVSS score + dampak bisnis.
"""


async def stream_chat(
    provider_type: str,
    model: str,
    api_key: str,
    system_prompt: str,
    messages: List[Dict[str, str]],
    base_url: Optional[str] = None,
) -> AsyncGenerator[str, None]:
    """Stream response dari LLM. Yield text chunks."""

    # ============ OpenAI / OpenAI-compatible (Mistral, Groq, DeepSeek, Custom) ============
    if provider_type in ("openai", "openai_compatible"):
        from openai import AsyncOpenAI

        kwargs = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url.rstrip("/")
        # Auto-detect base_url untuk provider umum kalau tidak di-set
        elif provider_type == "openai":
            # Default: gunakan endpoint OpenAI standar
            pass

        client = AsyncOpenAI(**kwargs)

        stream = await client.chat.completions.create(
            model=model,
            messages=[{"role": "system", "content": system_prompt}] + messages,
            stream=True,
            temperature=0.3,
        )
        async for chunk in stream:
            if chunk.choices and chunk.choices[0].delta.content:
                yield chunk.choices[0].delta.content

    # ============ Anthropic (Claude) ============
    elif provider_type == "anthropic":
        from anthropic import AsyncAnthropic

        kwargs = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url.rstrip("/")

        client = AsyncAnthropic(**kwargs)
        async with client.messages.stream(
            model=model,
            max_tokens=4096,
            system=system_prompt,
            messages=messages,
            temperature=0.3,
        ) as stream:
            async for text in stream.text_stream:
                yield text

    # ============ Google Gemini ============
    elif provider_type == "google":
        import google.generativeai as genai
        genai.configure(api_key=api_key)
        gm = genai.GenerativeModel(
            model_name=model,
            system_instruction=system_prompt,
        )
        history = []
        for m in messages[:-1]:
            history.append({
                "role": "user" if m["role"] == "user" else "model",
                "parts": [m["content"]],
            })
        chat = gm.start_chat(history=history)
        response = await chat.send_message_async(messages[-1]["content"], stream=True)
        async for chunk in response:
            if chunk.text:
                yield chunk.text

    else:
        yield f"[Provider type '{provider_type}' belum didukung]"
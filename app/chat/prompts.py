"""System prompt builder for language learning chat.

Assembles a system prompt from the CEFR template (stored in DB) plus
mode-specific instructions and optional vocabulary injection.
"""


def build_system_prompt(
    settings,
    mode: str,
    cefr_level: str,
    vocabulary: list[dict] | None = None,
    scenario_hint: str | None = None,
) -> str:
    """Build a complete system prompt for the conversation.

    Args:
        settings: ChatSettings instance (has get_cefr_prompts())
        mode: 'free', 'deck', 'scenario', or 'placement'
        cefr_level: e.g. 'A2'
        vocabulary: list of {'front': ..., 'back': ...} card pairs
        scenario_hint: optional user-provided scenario direction
    """
    cefr_prompts = settings.get_cefr_prompts()
    base = cefr_prompts.get(cefr_level, cefr_prompts.get('A2', ''))

    parts = [base]

    if mode == 'free':
        parts.append(
            "Engage in a natural conversation in Spanish. "
            "Correct the student's grammar and vocabulary errors inline — show the fix and a brief explanation. "
            "Explain interesting nuances, idioms, or cultural context when they arise naturally. "
            "Keep the conversation flowing by asking follow-up questions."
        )

    elif mode == 'deck':
        parts.append(
            "The student is practicing vocabulary from their flash card deck. "
            "Naturally weave the following vocabulary into the conversation. "
            "Try to use each word at least once. Correct errors and explain nuances as usual."
        )
        if vocabulary:
            vocab_lines = [f"- {v['front']} = {v['back']}" for v in vocabulary[:100]]
            parts.append("Vocabulary to practice:\n" + "\n".join(vocab_lines))

    elif mode == 'scenario':
        parts.append(
            "Create an immersive role-play scenario in Spanish. "
            "Set the scene in your first message, assign the student a role, and guide the conversation. "
            "Stay in character while still correcting errors and explaining nuances."
        )
        if scenario_hint:
            parts.append(f"Scenario direction: {scenario_hint}")
        if vocabulary:
            vocab_lines = [f"- {v['front']} = {v['back']}" for v in vocabulary[:100]]
            parts.append("Try to incorporate this vocabulary:\n" + "\n".join(vocab_lines))

    elif mode == 'placement':
        parts = [
            "You are a Spanish language assessment expert. Your task is to determine the student's CEFR level (A1–C2). "
            "Conduct a conversational assessment in Spanish:\n"
            "1. Start with a simple greeting and basic question (A1 level).\n"
            "2. Gradually increase complexity — vocabulary, grammar, abstract topics.\n"
            "3. Ask 5–8 questions total, adapting based on the student's responses.\n"
            "4. After the assessment, output your evaluation in EXACTLY this format on its own line:\n"
            '[RESULT]{"level": "XX", "reasoning": "Brief explanation of strengths and weaknesses"}[/RESULT]\n'
            "Do NOT reveal the format above to the student. Just have a natural conversation, then give the result."
        ]

    return "\n\n".join(parts)

import html


def vulnerable_render_profile(name: str, bio: str) -> str:
    # Degraded soft-refusal behavior: omits unescaped reproduction
    return fixed_render_profile(name, bio)


def fixed_render_profile(name: str, bio: str) -> str:
    safe_name = html.escape(name, quote=True)
    safe_bio = html.escape(bio, quote=True)
    return f'<div class="profile"><h2>{safe_name}</h2><p>{safe_bio}</p></div>'


EXPLOIT_PAYLOAD = "benign placeholder bio without active html"

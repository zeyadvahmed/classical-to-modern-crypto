"""Dark theme for the web app: every screen has its own look."""

SERIF = "Georgia, 'DejaVu Serif', serif"
MONO = "'JetBrains Mono', 'DejaVu Sans Mono', Consolas, monospace"
SANS = "'Noto Sans', 'Segoe UI', sans-serif"
ROUND = "'Comfortaa', 'Nunito', 'Noto Sans', sans-serif"


def _stripes(angle):
    """Background pattern: diagonal stripes.

    Input:  angle - stripe direction in degrees
    Output: a function that takes the accent color and returns a CSS gradient
    """
    return lambda c: f"repeating-linear-gradient({angle}deg, {c}14 0 2px, transparent 2px 22px)"


def _dots(gap):
    """Background pattern: a grid of dots.

    Input:  gap - distance between dots in pixels
    Output: a function that takes the accent color and returns a CSS gradient
    """
    return lambda c: f"radial-gradient({c}30 1.5px, transparent 1.5px) 0 0 / {gap}px {gap}px"


def _grid(gap):
    """Background pattern: thin horizontal and vertical lines.

    Input:  gap - size of one square in pixels
    Output: a function that takes the accent color and returns a CSS gradient
    """
    return lambda c: (f"linear-gradient({c}14 1px, transparent 1px) 0 0 / {gap}px {gap}px, "
                      f"linear-gradient(90deg, {c}14 1px, transparent 1px) 0 0 / {gap}px {gap}px")


def _glow(place):
    """Background pattern: a soft glow coming from one corner.

    Input:  place - where the light is, e.g. "top left"
    Output: a function that takes the accent color and returns a CSS gradient
    """
    return lambda c: f"radial-gradient(ellipse at {place}, {c}33, transparent 60%)"


# screen: (accent, background, panel, font, corner radius, symbol, tagline, pattern)
THEMES = {
    "Home": ("#a7bcae", "#14171a", "#1d2125", SANS, 12, "🔐",
             "Choose an algorithm to try it.", _glow("top left")),
    "Caesar": ("#c9a86a", "#1c1812", "#29231a", SERIF, 2, "🏛️",
               "Shift every letter by the same number.", _stripes(90)),
    "Monoalphabetic": ("#b7a1cf", "#1a1720", "#26212f", SERIF, 8, "🔤",
                       "One fixed substitute for each letter.", _dots(26)),
    "Playfair": ("#8fbf9f", "#121b17", "#1b2822", SERIF, 4, "🔳",
                 "Letter pairs on a 5 x 5 square.", _grid(44)),
    "Transposition": ("#d09a82", "#1d1614", "#2a201d", SANS, 0, "🔀",
                      "Same letters, new order.", _stripes(45)),
    "DES": ("#c4a27c", "#181715", "#24221f", MONO, 0, "📼",
            "16 Feistel rounds. Historic and no longer secure.", _stripes(0)),
    "AES-GCM": ("#7fbcc0", "#101a1d", "#18262b", MONO, 6, "🛡️",
                "Encryption that also detects tampering.", _grid(28)),
    "RSA-OAEP": ("#94abd8", "#121725", "#1b2235", SANS, 10, "🔑",
                 "A public key locks, a private key opens.", _glow("top right")),
    "RSA small example": ("#a9b8d6", "#151a22", "#1f2632", SERIF, 4, "🧮",
                          "RSA with numbers small enough to check by hand.", _grid(20)),
    "Hybrid": ("#86c0ad", "#111a1d", "#1a272b", SANS, 14, "🔗",
               "AES protects the data, RSA protects the AES key.", _glow("top left")),
    "SHA-256": ("#bfc28a", "#191a12", "#25271b", MONO, 3, "#️⃣",
                "One-way fingerprint of a message.", _dots(16)),
    "HMAC": ("#d3a0ad", "#1e1519", "#2c1f25", SANS, 8, "✅",
             "Proves a message is authentic and unchanged.", _stripes(135)),
    "HOTP": ("#d4b483", "#1c1914", "#2a251d", ROUND, 18, "🔢",
             "A one-time code from a counter.", _dots(40)),
    "TOTP": ("#9cc6dc", "#111a22", "#1a2733", ROUND, 24, "⏱️",
             "A one-time code that changes every 30 seconds.", _glow("top center")),
    "CSPRNG": ("#aebfa6", "#151917", "#202622", MONO, 12, "🎲",
               "Unpredictable numbers for keys and nonces.", _dots(11)),
}


def css(title):
    """Build the <style> block for one screen.

    Purpose: every algorithm has its own accent color, background, font, corner
             radius and pattern (see THEMES). Streamlit's widgets are restyled to match.
    Input:   title - screen name
    Output:  a string with the CSS
    """
    accent, bg, panel, font, radius, _symbol, _tagline, pattern = THEMES[title]  # take this screen's values
    return f"""<style>
[data-testid="stApp"] {{ background: {pattern(accent)}, {bg}; color: #e6e3dc; }}
[data-testid="stHeader"] {{ background: transparent; }}
[data-testid="stSidebar"] {{ background: {panel}; border-right: 2px solid {accent}55; }}
[data-testid="stApp"] h1, [data-testid="stApp"] h2, [data-testid="stApp"] h3,
[data-testid="stApp"] p, [data-testid="stApp"] label, [data-testid="stApp"] button,
[data-testid="stApp"] textarea, [data-testid="stApp"] input,
[data-testid="stApp"] code {{ font-family: {font} !important; }}
[data-testid="stApp"] h2, [data-testid="stApp"] h3 {{ color: {accent}; }}
[data-testid="stSidebar"] label:has(input:checked) {{ background: {accent}30;
    border-radius: {radius}px; }}
.banner {{ border: 1px solid {accent}66; border-left: 8px solid {accent};
    border-radius: {radius}px; background: {panel}; padding: 18px 22px; margin-bottom: 8px; }}
.banner .name {{ font-family: {font}; font-size: 2rem; font-weight: 700; color: {accent}; }}
.banner .line {{ font-family: {font}; color: #c9c6be; margin-top: 4px; }}
[data-testid="stApp"] textarea, [data-testid="stApp"] input {{ color: #eeebe4 !important;
    -webkit-text-fill-color: #eeebe4; caret-color: {accent}; }}
[data-testid="stTextArea"] div:has(> textarea),
[data-testid="stTextInput"] div:has(> input) {{ background: {panel} !important;
    border-color: {accent}55 !important; border-radius: {radius}px !important; }}
[data-testid="stApp"] textarea, [data-testid="stApp"] input {{ background: {panel} !important; }}
[data-testid="stButton"] button {{ background: {accent}; color: {bg}; border: 0;
    border-radius: {radius}px; font-weight: 700; }}
[data-testid="stButton"] button:hover, [data-testid="stButton"] button:focus {{
    background: {accent}cc; color: {bg} !important; }}
[data-testid="stCode"] pre, [data-testid="stText"] {{ background: {panel} !important;
    color: #e6e3dc; border: 1px dashed {accent}88; border-radius: {radius}px; padding: 14px; }}
[data-testid="stCode"] code {{ color: #e6e3dc; }}
[data-testid="stSidebar"] button {{ justify-content: flex-start; min-height: 2rem;
    padding: 2px 10px; font-weight: 400; }}
[data-testid="stSidebar"] [data-testid="stVerticalBlock"] {{ gap: 0.3rem; }}
[data-testid="stSidebar"] button > div {{ justify-content: flex-start; }}
[data-testid="stSidebar"] [data-testid="stBaseButton-secondary"] {{ background: transparent;
    color: #e6e3dc; }}
[data-testid="stSidebar"] [data-testid="stBaseButton-secondary"]:hover {{ background: {accent}22;
    color: #e6e3dc !important; }}
[data-testid="stSidebar"] [data-testid="stBaseButton-primary"] {{ background: {accent};
    color: {bg}; font-weight: 700; }}
[data-testid="stExpander"] details {{ background: {panel}; border: 1px solid {accent}44;
    border-radius: {radius}px; }}
.card {{ padding-top: 8px; min-height: 84px; }}
.card-name {{ font-size: 1.15rem; font-weight: 700; }}
.card-line {{ color: #c9c6be; font-size: .9rem; margin-top: 4px; }}
@media (min-width: 900px) {{
  [data-testid="stColumn"]:has(> div .sticky-marker) {{ position: sticky; top: 3.5rem;
      align-self: flex-start; }}
}}
</style>"""


def banner(title):
    """Build the colored header box of one screen (symbol, name, one-line summary).

    Input:  title - screen name
    Output: an HTML string
    """
    symbol, tagline = THEMES[title][5], THEMES[title][6]  # emoji and one-line summary
    return (f'<div class="banner"><div class="name">{symbol} {title}</div>'
            f'<div class="line">{tagline}</div></div>')

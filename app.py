"""Streamlit web version. Run: streamlit run app.py"""
import streamlit as st

from info import GROUPS, INFO
from pages import LABELS, PAGES
from themes import THEMES, banner, css

VERSION = "Final"
FAILURE_TESTS = {"Try wrong key", "Tamper", "Make invalid", "Expired code"}

st.set_page_config(page_title=f"Cryptography Toolkit ({VERSION})", page_icon="🔐", layout="wide")

# Values are kept in "data" so they survive switching between pages.
data = st.session_state.setdefault("data", {            # field values, kept between page changes
    title: {f.rstrip("*"): defaults.get(f.rstrip("*"), "") for f in fields}
    for title, (fields, _buttons, defaults) in PAGES.items()})
outputs = st.session_state.setdefault("outputs", {})    # result text of each screen
current = st.session_state.setdefault("page", "Home")   # name of the screen being shown
def go(title):
    """Change the current screen (called when a menu button or card is clicked).

    Input:  title - name of the screen, e.g. "AES-GCM" or "Home"
    Effect: st.session_state.page = title (Streamlit then redraws the page)
    """
    st.session_state.page = title


def save(title, name):
    """Remember what the user typed so it survives switching screens.

    Input:  title - the screen; name - the field name
    Effect: copies the widget value into data[title][name]
    """
    data[title][name] = st.session_state[f"{title}:{name}"]


def run(title, action):
    """Run one button action safely.

    Purpose: bad input must never crash the program. Any error from the algorithm
             files is caught and shown in the result box as "Error: ...".
    Input:   title  - the screen; action - the button function from pages.py
    Effect:  stores the result text in outputs[title] and updates the field boxes
    """
    values = dict(data[title])                          # work on a copy of the fields
    try:
        outputs[title] = action(values)                 # run the algorithm
    except Exception as error:
        outputs[title] = f"Error: {error}"              # show the problem instead of crashing
    data[title] = values                                # keep any field the action changed
    for name, value in values.items():
        st.session_state[f"{title}:{name}"] = value     # refresh the visible box
def menu_button(title, label):
    """Draw one sidebar button; the current screen is highlighted.

    Input: title - the screen it opens; label - the text with its symbol
    """
    st.sidebar.button(label, key=f"nav:{title}", on_click=go, args=(title,), width="stretch",
                      type="primary" if title == current else "secondary")


def show_home():
    """Draw the home screen: a banner, then one card per algorithm in each group.

    Layout: groups of 2 or 4 cards use 2 columns, other groups use 3 columns.
    """
    st.html(banner("Home"))
    for group, titles in GROUPS.items():
        st.subheader(group)
        per_row = 2 if len(titles) in (2, 4) else 3     # cards per row
        for start in range(0, len(titles), per_row):
            for column, title in zip(st.columns(per_row), titles[start:start + per_row]):
                with column.container(border=True):
                    accent, symbol, tagline = THEMES[title][0], THEMES[title][5], THEMES[title][6]  # this screen's theme values
                    st.html(f'<div class="card" style="border-top:4px solid {accent}">'
                            f'<div class="card-name" style="color:{accent}">{symbol} {title}</div>'
                            f'<div class="card-line">{tagline}</div></div>')
                    st.button("Open", key=f"open:{title}", on_click=go, args=(title,),
                              width="stretch")


def show_buttons(title, buttons):
    """Draw a list of action buttons, two per row.

    Input: title - the screen; buttons - list of (label, action) pairs
    """
    for start in range(0, len(buttons), 2):
        row = buttons[start:start + 2]
        for column, (label, action) in zip(st.columns(len(row)), row):
            column.button(label, key=f"{title}:button:{label}", on_click=run,
                          args=(title, action), width="stretch")


def show_algorithm(title):
    """Draw the screen of one algorithm.

    Parts: banner, "How it works" panel, input fields (left column), then buttons,
           failure tests and the result box (right column), and a demo tip.
    """
    fields, buttons, _ = PAGES[title]
    how, demo = INFO[title]
    st.html(banner(title))
    with st.expander("How it works", expanded=False):
        st.write(how)

    inputs, actions = st.columns([1.15, 1], gap="large")
    with inputs:
        st.subheader("Data")
        for field in fields:
            name, multi = field.rstrip("*"), field.endswith("*")
            key = f"{title}:{name}"
            if key not in st.session_state:
                st.session_state[key] = data[title][name]
            widget = st.text_area if multi else st.text_input  # * = multi-line field
            widget(LABELS.get(name, name), key=key, on_change=save, args=(title, name))
    with actions:
        st.html('<div class="sticky-marker"></div>')
        st.subheader("Actions")
        show_buttons(title, [b for b in buttons if b[0] not in FAILURE_TESTS])
        failures = [b for b in buttons if b[0] in FAILURE_TESTS]  # buttons that demonstrate an attack
        if failures:
            st.caption("Failure tests")
            show_buttons(title, failures)
        st.subheader("Result")
        if title in outputs:
            st.code(outputs[title], language=None, wrap_lines=True)
        else:
            st.caption("Nothing yet.")
        st.caption(f"Demo tip: {demo}")


st.html(css(current))                                   # apply this screen's theme
st.sidebar.title("Cryptography Toolkit")
st.sidebar.caption(f"{VERSION} version. Educational use only.")
menu_button("Home", "🏠 Home")
for group, titles in GROUPS.items():
    st.sidebar.caption(group.upper())
    for title in titles:
        menu_button(title, f"{THEMES[title][5]} {title}")

if current == "Home":                                   # choose which screen to draw
    show_home()
else:
    show_algorithm(current)

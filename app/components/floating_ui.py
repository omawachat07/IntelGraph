"""
IntelGraph Floating UI Integration Component.
Implements Floating UI positioning and interaction principles:
- Anchor-aware positioning (computePosition)
- Viewport collision detection with flip() and shift({ padding: 8 })
- Offset spacing (offset(6))
- Accessible dismissal via Escape key and outside click
- Window resize and scroll recalculation
- Z-index elevation (99999) to prevent container clipping
"""

import html
from pathlib import Path

import streamlit as st

LIB_DIR = Path(__file__).resolve().parent.parent.parent / "lib" / "floating-ui"
CORE_JS_PATH = LIB_DIR / "floating-ui.core.umd.min.js"
DOM_JS_PATH = LIB_DIR / "floating-ui.dom.umd.min.js"

_floating_ui_js_cache = None


def get_floating_ui_script() -> str:
    """Load and return the bundled Floating UI UMD script."""
    global _floating_ui_js_cache
    if _floating_ui_js_cache is None:
        core_js = ""
        dom_js = ""
        if CORE_JS_PATH.exists():
            core_js = CORE_JS_PATH.read_text(encoding="utf-8")
        if DOM_JS_PATH.exists():
            dom_js = DOM_JS_PATH.read_text(encoding="utf-8")
        _floating_ui_js_cache = f"""
        <script>
        (function() {{
            if (!window.FloatingUIDOM) {{
                {core_js}
                {dom_js}
            }}
        }})();
        </script>
        """
    return _floating_ui_js_cache


def inject_floating_ui_runtime() -> None:
    """Inject Floating UI runtime into the Streamlit host page."""
    st.markdown(get_floating_ui_script(), unsafe_allow_html=True)


def render_floating_search_helper(
    sample_queries: list[dict[str, str]],
    target_input_selector: str = "[data-testid='stTextInput'] input",
    container_key: str = "floating-suggestions",
) -> None:
    """
    Render an accessible floating suggestion panel anchored to the active search input.
    Uses Floating UI computePosition, flip, shift, and offset.
    Supports keyboard Escape dismissal and outside-click dismissal.
    """
    items_html = ""
    for item in sample_queries:
        val = html.escape(item.get("value", ""))
        label = html.escape(item.get("label", ""))
        badge = html.escape(item.get("type", "IOC").upper())
        items_html += f"""
        <div class="ig-suggestion-item" data-val="{val}" tabindex="0" role="option">
            <span class="ig-badge ig-badge-domain" style="font-size: 0.68rem;">{badge}</span>
            <code class="ig-mono" style="color: #00E5A3; margin: 0 6px;">{val}</code>
            <span style="color: #9BA3B8; font-size: 0.74rem;">{label}</span>
        </div>
        """

    floating_html = f"""
    <div id="{container_key}-wrap" style="position: relative; width: 100%;">
        <div id="{container_key}-panel" class="ig-floating-panel" role="listbox" aria-label="Suggested threat observables" style="display: none; position: fixed; z-index: 99999;">
            <div style="font-size: 0.70rem; font-weight: 700; color: #656D84; text-transform: uppercase; letter-spacing: 0.05em; padding: 6px 12px; border-bottom: 1px solid #252B3D;">
                Suggested Search Observables (Click or press Enter to populate)
            </div>
            <div class="ig-suggestions-list">
                {items_html}
            </div>
        </div>
    </div>
    <script>
    (function() {{
        function initFloatingSuggestions() {{
            const input = document.querySelector("{target_input_selector}");
            const panel = document.getElementById("{container_key}-panel");
            if (!input || !panel) return;

            function updatePosition() {{
                if (window.FloatingUIDOM && panel.style.display !== "none") {{
                    window.FloatingUIDOM.computePosition(input, panel, {{
                        placement: "bottom-start",
                        middleware: [
                            window.FloatingUIDOM.offset(6),
                            window.FloatingUIDOM.flip(),
                            window.FloatingUIDOM.shift({{ padding: 12 }})
                        ]
                    }}).then(({{x, y}}) => {{
                        panel.style.left = `${{x}}px`;
                        panel.style.top = `${{y}}px`;
                        panel.style.width = `${{Math.max(340, Math.min(input.offsetWidth, 640))}}px`;
                    }});
                }}
            }}

            function show() {{
                panel.style.display = "block";
                updatePosition();
            }}

            function hide() {{
                panel.style.display = "none";
            }}

            // Event bindings
            input.addEventListener("focus", show);
            input.addEventListener("input", updatePosition);

            // Item click selection
            panel.querySelectorAll(".ig-suggestion-item").forEach(item => {{
                item.addEventListener("click", () => {{
                    const val = item.getAttribute("data-val");
                    if (val) {{
                        input.value = val;
                        input.dispatchEvent(new Event("input", {{ bubbles: true }}));
                        input.dispatchEvent(new Event("change", {{ bubbles: true }}));
                        hide();
                        input.focus();
                    }}
                }});
                item.addEventListener("keydown", (e) => {{
                    if (e.key === "Enter" || e.key === " ") {{
                        e.preventDefault();
                        item.click();
                    }}
                }});
            }});

            // Accessible dismissal: Outside click
            document.addEventListener("click", (e) => {{
                if (!panel.contains(e.target) && e.target !== input) {{
                    hide();
                }}
            }});

            // Accessible dismissal: Escape key
            document.addEventListener("keydown", (e) => {{
                if (e.key === "Escape" && panel.style.display !== "none") {{
                    hide();
                    input.focus();
                }}
            }});

            // Scroll & resize boundary adaptation
            window.addEventListener("scroll", updatePosition, true);
            window.addEventListener("resize", updatePosition);
        }}

        // Run after Streamlit rendering pass
        setTimeout(initFloatingSuggestions, 250);
    }})();
    </script>
    """
    st.markdown(floating_html, unsafe_allow_html=True)


def render_copy_button(value: str, button_id: str, label: str = "Copy") -> None:
    """
    Render a copy button with an anchor-positioned Floating UI tooltip.
    Tooltips display 'Copied to clipboard!', flip/shift into view, and dismiss automatically or via Esc/outside click.
    """
    safe_val = html.escape(value)
    safe_label = html.escape(label)

    btn_html = f"""
    <div style="display: inline-flex; align-items: center; position: relative;">
        <button id="btn-{button_id}" class="ig-copy-btn" type="button" aria-label="Copy {safe_val}">
            <svg style="width: 13px; height: 13px; margin-right: 4px; vertical-align: middle;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
            </svg>
            {safe_label}
        </button>
        <div id="tip-{button_id}" class="ig-floating-tooltip" role="tooltip" style="display: none; position: fixed; z-index: 99999;">
            Copied to clipboard!
        </div>
    </div>
    <script>
    (function() {{
        const btn = document.getElementById("btn-{button_id}");
        const tip = document.getElementById("tip-{button_id}");
        if (!btn || !tip) return;

        let timer = null;

        function showTip() {{
            tip.style.display = "block";
            if (window.FloatingUIDOM) {{
                window.FloatingUIDOM.computePosition(btn, tip, {{
                    placement: "top",
                    middleware: [
                        window.FloatingUIDOM.offset(6),
                        window.FloatingUIDOM.flip(),
                        window.FloatingUIDOM.shift({{ padding: 8 }})
                    ]
                }}).then(({{x, y}}) => {{
                    tip.style.left = `${{x}}px`;
                    tip.style.top = `${{y}}px`;
                }});
            }}
            clearTimeout(timer);
            timer = setTimeout(hideTip, 2200);
        }}

        function hideTip() {{
            tip.style.display = "none";
            clearTimeout(timer);
        }}

        btn.addEventListener("click", (e) => {{
            e.stopPropagation();
            showTip();
            try {{
                if (navigator.clipboard && navigator.clipboard.writeText) {{
                    navigator.clipboard.writeText("{safe_val}").catch(() => {{}});
                }}
            }} catch (err) {{}}
        }});

        // Dismissal handlers
        document.addEventListener("keydown", (e) => {{
            if (e.key === "Escape") hideTip();
        }});
        document.addEventListener("click", (e) => {{
            if (!btn.contains(e.target) && tip.style.display !== "none") hideTip();
        }});
    }})();
    </script>
    """
    st.markdown(btn_html, unsafe_allow_html=True)

"""Load prompt templates from the prompts directory.

By default prompts are read from ``src/prompts/`` (shipped with the package).
Set ``DOCKERPULSE_PROMPTS_DIR`` to an absolute path to use a custom directory
instead — useful for tuning or A/B testing prompts without changing source code.

Each prompt is stored as a plain ``.md`` file whose stem is the prompt name::

    src/prompts/heal_system.md  →  load_prompt("heal_system")
"""

import os
from functools import lru_cache
from pathlib import Path

_BUILTIN_PROMPTS_DIR = Path(__file__).parent.parent / "prompts"


def _prompts_dir() -> Path:
    custom = os.getenv("DOCKERPULSE_PROMPTS_DIR")
    return Path(custom) if custom else _BUILTIN_PROMPTS_DIR


@lru_cache(maxsize=None)
def load_prompt(name: str) -> str:
    """Return the contents of ``<prompts_dir>/<name>.md``.

    Results are cached so disk reads happen only once per process.
    Raises ``FileNotFoundError`` with a helpful message if the file is missing.
    """
    path = _prompts_dir() / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(
            f"Prompt '{name}' not found at {path}. "
            "Create the file or set DOCKERPULSE_PROMPTS_DIR to a directory that contains it."
        )
    return path.read_text(encoding="utf-8").strip()

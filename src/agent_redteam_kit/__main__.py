"""Allow ``python -m agent_redteam_kit``."""

import sys

from .cli import main

sys.exit(main())

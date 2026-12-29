import sys
if sys.flags.optimize:
    raise SystemExit('Optimized interpretation is not supported')
from .cli import main
raise SystemExit(main())

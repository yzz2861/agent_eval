name = "minidump"

try:
	from minidump.name_sources import *
except Exception:
	# Keep the package importable in stripped-down deployments where an
	# optional dependency is unavailable.  The module remains importable by its
	# full path in that case.
	pass

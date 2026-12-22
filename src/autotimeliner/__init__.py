"""AutoTimeliner: automagically extract forensic timeline from volatile memory dumps."""

from importlib import metadata as _metadata

try:
    __version__ = _metadata.version("autotimeliner")
except _metadata.PackageNotFoundError:  # running from a source tree
    __version__ = "2.2.0"

__author__ = "Andrea Fortuna"
__email__ = "andrea@andreafortuna.org"

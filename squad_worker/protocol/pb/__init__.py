
"""Flat imports for the copied ``*_pb2.py`` modules.

Every generated module is imported defensively: a single incompatible protobuf
runtime should not break the whole protocol package.  The submodules are still
available directly (``from squad_worker.protocol.pb import infoClan_pb2``).
"""
from __future__ import annotations

import logging

_LOG = logging.getLogger(__name__)

_PB_MODULES = (
    "data_pb2",
    "encode_id_clan_pb2",
    "infoClan_pb2",
    "my_message_pb2",
    "reqClan_pb2",
    "StartMatch_pb2",
    "thunderFF_pb2",
)

for _module_name in _PB_MODULES:
    try:
        globals()[_module_name] = __import__(
            f"{__name__}.{_module_name}", fromlist=[_module_name]
        )
    except Exception as exc:  # pragma: no cover - depends on installed protobuf
        globals()[_module_name] = None
        _LOG.warning("protobuf module %s unavailable: %s", _module_name, exc)

del _module_name

__all__ = list(_PB_MODULES)


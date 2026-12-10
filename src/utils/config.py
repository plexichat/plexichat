"""config utility - proxy to common_utils so ``utils.config`` resolves in the app."""

from .common_utils.utils.config import (
    ConfigLoader as ConfigLoader,
    MalformedConfigAction as MalformedConfigAction,
    SharedConfigEpoch as SharedConfigEpoch,
    bump_config_epoch as bump_config_epoch,
    get_config_epoch as get_config_epoch,
    setup as setup,
    get as get,
    set as set,
    get_all as get_all,
    reload as reload,
    merge_overlay as merge_overlay,
)

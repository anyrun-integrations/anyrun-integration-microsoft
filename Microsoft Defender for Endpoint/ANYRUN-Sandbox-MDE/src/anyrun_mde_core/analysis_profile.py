"""Validate configuration before dispatch, and never attach user tags."""
from __future__ import annotations

import copy


def validate_profiles(value):
    if not isinstance(value, dict):
        raise ValueError('ANYRUN_COMMENT_ANALYSIS_OPTIONS must be an object.')
    result = copy.deepcopy(value)
    for platform in ('windows', 'linux'):
        options = result.get(platform)
        if not isinstance(options, dict) or not options:
            raise ValueError(f'Missing {platform} analysis profile.')
        if options.get('opt_privacy_type') not in {'bylink', 'owner', 'byteam', 'public'}:
            raise ValueError(f'Invalid {platform} opt_privacy_type. Use bylink, owner, byteam or public; private is not an API value.')
        timeout = options.get('opt_timeout', 240)
        if type(timeout) is not int or not 10 <= timeout <= 660:
            raise ValueError(f'Invalid {platform} opt_timeout; expected an integer from 10 to 660.')
        options.pop('user_tags', None)
    return result

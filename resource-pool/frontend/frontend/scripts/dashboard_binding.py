"""Bind only the known packaged Prometheus reference, preserving custom panels."""
LEGACY_PROMETHEUS_UIDS = {'k31-pool-prometheus'}


def bind_packaged_prometheus(value, uid='prometheus'):
    changed = 0
    if isinstance(value, dict):
        if value.get('type') == 'prometheus' and value.get('uid') in LEGACY_PROMETHEUS_UIDS:
            value['uid'] = uid; changed += 1
        if isinstance(value.get('datasource'), str) and value['datasource'] in LEGACY_PROMETHEUS_UIDS:
            value['datasource'] = uid; changed += 1
        for child in value.values(): changed += bind_packaged_prometheus(child, uid)
    elif isinstance(value, list):
        for child in value: changed += bind_packaged_prometheus(child, uid)
    return changed

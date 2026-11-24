@cached(ttl=10, prefix="has_perm", single_flight=True)
def _compute_has_permission(self):
    return True

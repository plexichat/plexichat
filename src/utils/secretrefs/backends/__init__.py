"""Secret provider backends. Imported lazily by the registry.

Each backend lives in its own module (env, file, keyring, vault, aws, gcp, azure,
k8s) and is imported on first use so optional cloud SDKs are only required when a
deployment actually references them.
"""

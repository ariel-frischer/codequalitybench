# Metadata Cache preview

This invented package sketches an ordered metadata cache. CodeQualityBench
stores the repository as text so it cannot be installed or executed.

Public API sketch:

    from metadata_cache import Cache, MissingRecord

    cache = Cache()
    cache.put("invented-entry-a", {"value": 1})
    cache.get("invented-entry-a")

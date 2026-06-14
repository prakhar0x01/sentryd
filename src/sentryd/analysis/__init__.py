"""Analysis layer: static tier, LLM tier, and correlation.

Pipeline position: ``ingest → enrich → analysis → output``. The static tier is
free and always runs; the LLM tier is expensive and runs only on flagged
artifacts, on relevant slices only.
"""

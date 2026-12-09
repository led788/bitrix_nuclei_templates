# Upstream archive

This directory keeps the original templates from the three source repositories
for attribution and reference. It is **not** the active scan set.

- Duplicate IDs and paths are expected here.
- Some templates are intrusive or destructive. Do not run `nuclei -t archive`.
- The curated, deduplicated set is in `../templates/`.
- `nuclei -validate -t archive/upstream` passes but prints duplicate-ID warnings.

Mapping of removed/replaced templates: `../docs/duplicates.md`.

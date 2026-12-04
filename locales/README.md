# SALTICOR Localization Packs (`locales/`)

SALTICOR Command Center loads all UI labels, risk verdicts, step-by-step action checklists, and bilingual PDF templates dynamically from JSON packs inside this folder.

## Adding a New Language via Pull Request

1. Copy `en.json` to `<iso_639_1_code>.json` (e.g., `pt.json`, `ja.json`).
2. Update `code`, `name`, `native_name`, `direction` (`ltr` or `rtl`), and `font_family`.
3. Translate all keys under `ui`, `verdicts`, `scan_checklist`, `scan_templates`, and `pdf`.
4. If your language uses a non-Latin script without a bundled font in `fonts/`, include its static Noto Sans `-Regular.ttf` in `fonts/` and register it in `pdf_generator.py`.
5. Test locally with `GET /api/locales/<code >` and `GET /api/generate-pdf/1?lang=<code>`.

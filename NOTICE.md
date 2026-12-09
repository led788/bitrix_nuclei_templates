# Sources and attribution

This repository contains curated templates and original upstream templates.

## Upstream repositories

| Source | Repository | License | Usage |
|---|---|---|---|
| ProjectDiscovery | https://github.com/projectdiscovery/nuclei-templates | MIT | 9 Bitrix templates, kept in `archive/upstream/projectdiscovery/` and used as canonical for `CVE-2023-1719`, `bitrix-detect`, `bitrix-login`, `bitrix-fpd`, `bitrix24-installer` |
| cleverg0d | https://github.com/cleverg0d/bitrix-nuclei-templates | MIT | 34 templates, kept in `archive/upstream/cleverg0d/`; several were merged or replaced by curated checks |
| emadshanab | https://github.com/emadshanab/nuclei-bitrix-templates | not stated in the repository | 11 templates, kept in `archive/upstream/emadshanab/` for reference; check the upstream repository before redistribution |

The original files in `archive/upstream/` are unmodified except for the removal
of one invalid top-level `author` key in `MULTI-bitrix-ultimate-checks.yaml`.

## Research references

The curated Aspro, eSolutions/KDA, Sotbit and JCode checks are based on public
advisories and vendor documentation:

- 1C-Bitrix vulnerability registry: https://www.1c-bitrix.ru/vul/
- 1C-Bitrix third-party module registry: https://www.1c-bitrix.ru/vul_dev/
- Aspro: https://aspro.ru/news/vzlomy-saytov-aspro/, https://aspro.ru/kb/article/446/, https://aspro.ru/kb/article/459/, https://aspro.ru/kb/article/777/
- eSolutions: https://esolutions.su/bezopastnost-saytov/dorabotki-bezopasnosti-moduley-importa/
- Mayak: https://mayakit.ru/about/news/bezopacnost-sajtov
- Sotbit: https://www.sotbit.ru/info/module/1c-bitrix-security-patch.html
- BitrixProbe (Apache-2.0): https://github.com/ErSilh0x/bitrixprobe
- Pentestnotes: https://pentestnotes.ru/notes/bitrix_pentest_full/, https://pentestnotes.ru/notes/bitrix_excel_rce/
- BDU FSTEC: https://bdu.fstec.ru/
- NVD: https://nvd.nist.gov/

No vendor source code, patcher binaries or proprietary module files are
redistributed in this repository. Detection markers are short public strings
needed to identify the corresponding pages.

## Nuclei

Nuclei is developed by ProjectDiscovery and licensed under the MIT license:
https://github.com/projectdiscovery/nuclei

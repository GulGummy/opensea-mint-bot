#!/bin/sh
if git grep -inE 'seed phrase|mnemonic|api[_-]?key[[:space:]]*[:=][[:space:]]*[A-Za-z0-9]{16,}|[A-Za-z0-9._%+-]+@(gmail|proton|yahoo|outlook)\.' $(git rev-list --all) -- . ':!scan-leak.sh'; then echo 'BOCOR: temuan di atas'; exit 1; else echo 'bersih: tidak ada secret bocor'; fi

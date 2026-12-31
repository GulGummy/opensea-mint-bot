#!/bin/sh
git grep -inE 'seed phrase|mnemonic|api[_-]?key[[:space:]]*[:=][[:space:]]*[A-Za-z0-9]{16,}|[A-Za-z0-9._%+-]+@(gmail|proton|yahoo|outlook)\.' $(git rev-list --all) -- . ':!scan-leak.sh' && echo 'BOCOR: temuan di atas' || echo 'bersih: tidak ada secret bocor'

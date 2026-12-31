#!/bin/sh
# Scan kebocoran secret/data pribadi di repo dan riwayat git.
git grep -inE 'private[_-]?key|seed phrase|mnemonic|api[_-]?key[[:space:]]*[:=][[:space:]]*[A-Za-z0-9]{16,}|0x[0-9a-fA-F]{64}|[A-Za-z0-9._%+-]+@(gmail|proton|yahoo|outlook)\.' $(git rev-list --all) -- . && echo 'BOCOR: temuan di atas' || echo 'bersih: tidak ada secret bocor'

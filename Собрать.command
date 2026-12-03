#!/bin/bash
cd "$(dirname "$0")"
bash macos/build.command
result=$?
if [ "$result" -ne 0 ]; then
    printf '\nСборка не завершена. Причина указана выше; инструкция — в README.md.\n'
fi
if [ -t 0 ]; then
    read -r -p 'Нажмите Enter, чтобы закрыть окно…' _reply
fi
exit "$result"

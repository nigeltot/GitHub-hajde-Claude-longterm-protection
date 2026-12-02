#!/bin/zsh -f
# Double-click starts only the local rollback-only acceptance transaction.
exec /usr/bin/python3 -I -B "${0:A:h}/manage.py" --trial

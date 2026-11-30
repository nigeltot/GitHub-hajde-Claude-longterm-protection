#!/bin/zsh -f
exec /usr/bin/python3 -I -B "${0:A:h}/manage.py" install

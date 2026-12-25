# AICX OS user profile
if [ -z "$DISPLAY" ] && [ "$(tty 2>/dev/null)" = "/dev/tty1" ]; then
  exec startx /usr/bin/aicx-session -- :0 vt1 -keeptty -nolisten tcp
fi
if [ -f "$HOME/.bashrc" ]; then . "$HOME/.bashrc"; fi

Matching Defaults entries for fxuser on testhost:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin,
    use_pty, !authenticate, timestamp_timeout=-1, env_keep+="FOO BAR",
    exempt_group=fxgrp

Runas and Command-specific defaults for fxuser:
    Defaults>root insults    Defaults!/usr/bin/ls !lecture

User fxuser may run the following commands on testhost:

Sudoers entry: /etc/sudoers.d/90-fx
    RunAsUsers: ALL
    Options: setenv, noexec
    Commands:
	ALL
exit=0

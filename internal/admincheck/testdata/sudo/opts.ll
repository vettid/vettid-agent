Matching Defaults entries for fxuser on testhost:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin,
    use_pty

Runas and Command-specific defaults for fxuser:
    Defaults!/bin/true !authenticate

User fxuser may run the following commands on testhost:

Sudoers entry: /etc/sudoers.d/90-fx
    RunAsUsers: root
    Commands:
	/usr/bin/id

Sudoers entry: /etc/sudoers.d/90-fx
    RunAsUsers: ALL
    Options: setenv, !authenticate
    Commands:
	/bin/true
exit=0

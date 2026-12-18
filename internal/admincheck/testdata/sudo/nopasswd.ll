Matching Defaults entries for fxuser on testhost:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin,
    use_pty

User fxuser may run the following commands on testhost:

Sudoers entry: /etc/sudoers.d/90-fx
    RunAsUsers: ALL
    RunAsGroups: ALL
    Options: !authenticate
    Commands:
	/usr/bin/apt
	/usr/bin/ls
exit=0

Matching Defaults entries for alice on testhost:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin,
    use_pty

User alice may run the following commands on testhost:

Sudoers entry: /etc/sudoers.d/90-cloud-init-users
    RunAsUsers: ALL
    Options: !authenticate
    Commands:
	ALL
exit=0

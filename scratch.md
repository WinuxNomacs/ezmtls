# Scratch

# Setting up vscode for Linux

## Stop windows from breaking Linux paths
Edit `/etc/wsl.conf`
```
# Add the following section to disable the Windows path var from being appended to the Linux path
[interop]
appendWindowsPath=false
```

## Adding to path in Linux
export PATH="/mnt/c/Users/winux/AppData/Local/Programs/Microsoft VS Code/bin":$PATH
export PATH=$PATH:/usr/local/go/bin


### Bash:
https://security.stackexchange.com/questions/74345/provide-subjectaltname-to-openssl-directly-on-the-command-line
https://medium.com/@antelle/how-to-generate-a-self-signed-ssl-certificate-for-an-ip-address-f0dd8dddf754

### Python:
https://gist.github.com/bloodearnest/9017111a313777b9cce5
https://nachtimwald.com/2019/11/14/python-self-signed-cert-gen/


### OpenSSL Docs
https://www.openssl.org/docs/manmaster/man7/


### CFSSL
https://github.com/cloudflare/cfssl


### Python Click
https://click.palletsprojects.com/en/8.1.x/quickstart/#basic-concepts-creating-a-command
https://click.palletsprojects.com/en/8.1.x/commands/
https://pymbook.readthedocs.io/en/latest/click.html
https://realpython.com/python-click/#why-use-click-for-cli-development

# golang vscode debug settings
https://github.com/golang/vscode-go/wiki/debugging


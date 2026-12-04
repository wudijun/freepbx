# FreePBX Admin Panel RCE Reports

Two authenticated remote code execution vulnerabilities in the FreePBX administration panel, affecting versions 15, 16, 17 and the latest code on GitHub.

| Report | Vector |
| --- | --- |
| [File Inclusion RCE](file-inclusion-rce/) | Unvalidated module upload + `include()` on user-controlled `rawname` |
| [Backup Upload Path Traversal RCE](backup-upload-rce/) | `dzuuid` traversal → overwrite the `asterisk` crontab |

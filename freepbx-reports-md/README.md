# FreePBX Admin Panel — Authenticated RCE Reports

Two authenticated remote code execution chains in the FreePBX administration panel, affecting versions **15, 16, 17** and the latest code on GitHub.

| Report | Vector |
| --- | --- |
| [Admin Panel File Inclusion RCE](file-inclusion-rce.md) | Unvalidated module upload + `include()` on user-controlled `rawname` |
| [Backup Upload Path Traversal RCE](backup-upload-rce.md) | `dzuuid` traversal → overwrite the `asterisk` crontab |


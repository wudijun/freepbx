# FreePBX Admin Panel RCE Reports

Two authenticated remote code execution vulnerabilities in the FreePBX administration panel, affecting versions 15, 16, 17 and the latest code on GitHub.

| Report | Vector |
| --- | --- |
| [File Inclusion RCE](file-inclusion-rce/) | Unvalidated module upload + `include()` on user-controlled `rawname` |
| [Backup Upload Path Traversal RCE](backup-upload-rce/) | `dzuuid` traversal → overwrite the `asterisk` crontab |

Both reports are English translations of the original Chinese write-ups and require administrator credentials to exploit. The material is provided for authorised security testing and defensive research.

## View as a website (GitHub Pages)

GitHub's repository file view does not render HTML files, and it refuses to display individual files larger than 1 MB. This folder is therefore split so that every file stays small:

- each report is an `index.html` of ~25 KB
- its screenshots live in `images/` as separate PNG files (each < 0.5 MB)

To publish the reports:

1. Create a repository and push the contents of this folder (not the folder itself).
2. Go to **Settings → Pages**.
3. Under **Build and deployment**, choose **Deploy from a branch**, select your branch and `/ (root)`, then save.
4. Open `https://<username>.github.io/<repo>/` after Pages finishes publishing.

Relative links (`file-inclusion-rce/`, `backup-upload-rce/`) resolve automatically on Pages.

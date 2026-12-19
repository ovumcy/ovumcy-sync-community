# internal/security

`common_passwords.txt` is the list `ValidatePassword` refuses: one password per line, lower-cased,
trimmed, at least 12 characters (shorter ones are already refused by the length rule).

- Source: SecLists (https://github.com/danielmiessler/SecLists), MIT License.
- Commit: `9e869e944d309a0e779d73be15ad9aae8797601f`.
- Files: `Passwords/Leaked-Databases/rockyou-75.txt`, `rockyou-70.txt`, `phpbb.txt`, `myspace.txt`,
  concatenated in that order, lower-cased, deduplicated (first occurrence kept), printable entries only.
- Licence and attribution: `THIRD_PARTY_LICENSES.md` at the repository root.

To refresh it, repeat the filter against a newer commit and update the commit above; the list
shape is pinned by `TestCommonPasswordListShape`.

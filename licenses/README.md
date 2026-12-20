# Third-party license texts

License texts of the third-party components redistributed in the container image. `NOTICE` says
which component is under which license. The image holds both under
`/usr/share/doc/packagebehaviorguardian/`.

| Path | Covers |
|---|---|
| `malcontent/LICENSE` | malcontent v1.28.0 (`/usr/local/bin/mal`) |
| `malcontent/yara-x-LICENSE` | YARA-X, linked into `mal` |
| `malcontent/rules/` | Third-party YARA rules embedded in `mal`, one file per source. `YARAForge.txt` is the header of each rule set of the YARA-Forge package, with its license |
| `guarddog/` | GuardDog 3.2.0, and YARA (compiled into yara-python) |
| `pygit2/` | pygit2 1.18.2: GPL-2.0 with linking exception |
| `common/` | GPL, LGPL and MPL texts for the base image's packages and certifi |

Other texts are already in the image, next to what they cover: Python packages in
`/opt/guarddog/lib/python3*/site-packages/*.dist-info/`, the Java runtime in `/opt/jre/legal/`, Java
libraries inside their jars.

When malcontent, GuardDog or pygit2 is updated, update these files and `NOTICE` from the same
version (malcontent: `LICENSE` and `third_party/yara/*/LICENSE*`).

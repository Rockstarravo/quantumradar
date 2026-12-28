# Fonts

Served from the console itself, never from a font CDN. Both are under the SIL Open Font License 1.1; each license is beside the files. Neither release declares a Reserved Font Name, so the subsets keep their names.

| Files                                   | Release                                                                                                                                | Archive SHA-256                                                    |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `Inter-{Regular,Medium,SemiBold}.woff2` | [Inter 4.1](https://github.com/rsms/inter/releases/tag/v4.1), `web/` in `Inter-4.1.zip`                                                | `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e` |
| `JetBrainsMono-Regular.woff2`           | [JetBrains Mono 2.304](https://github.com/JetBrains/JetBrainsMono/releases/tag/v2.304), `fonts/webfonts/` in `JetBrainsMono-2.304.zip` | `6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf` |

Latin subsets, made with fonttools 4.60.2 and brotli 1.2.1:

```sh
U='U+0020-007E,U+00A0-017F,U+02C6,U+02DA,U+02DC,U+2013,U+2014,U+2018-201A,U+201C-201E,U+2020-2022,U+2026,U+2030,U+2039,U+203A,U+20AC,U+2122,U+2190-2193,U+2212,U+2713,U+FFFD'
for w in Regular Medium SemiBold; do
  pyftsubset Inter-$w.woff2 --unicodes="$U" --flavor=woff2 \
    --layout-features='kern,liga,calt,ccmp,locl,mark,mkmk,tnum,case' --output-file=out/Inter-$w.woff2
done
pyftsubset JetBrainsMono-Regular.woff2 --unicodes="$U" --flavor=woff2 \
  --layout-features='kern,ccmp,locl,mark,mkmk,zero' --output-file=out/JetBrainsMono-Regular.woff2
```

JetBrains Mono's ligatures are left out on purpose: a command must show the characters it holds.

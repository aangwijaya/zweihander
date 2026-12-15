# Pemeriksaan cost boleh membaca akun provider lewat token read-only

Kasus tagihan Cloudflare yang menjadi acuan berakar pada tidak adanya **Cost Guardrail** di level akun, yang tidak terlihat dari kode, sehingga analisis statis saja tidak cukup. Zweihander boleh membaca setting budget alert, spend limit, dan batas pemakaian di akun cloud atau provider LLM, dengan tiga syarat: hanya dengan opt-in `--online`, hanya dengan token read-only dari environment variable, dan tidak pernah menulis apa pun. **Host Scanner** tetap tanpa jaringan; akses ini hanya milik pemeriksaan cost.

## Considered Options

- **Statis saja, dengan keterbatasan yang disebut jujur di README.** Ditolak karena pola loop di kode hanya menangkap sebagian kasus, sedangkan batas di akun adalah pengaman terakhir yang paling sering terlupa.

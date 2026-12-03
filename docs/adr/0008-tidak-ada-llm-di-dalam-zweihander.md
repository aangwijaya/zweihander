# Tidak ada LLM di dalam Zweihander

Zweihander memeriksa keamanan pemakaian AI, tetapi penilaiannya sendiri sepenuhnya deterministik sampai setidaknya v0.4: tidak ada LLM yang menilai, menyaring, atau menjelaskan **Finding**. Alasannya: hasil scan harus bisa diulang, isi repo yang dipindai bisa berisi prompt injection yang ditujukan ke auditor itu sendiri, memakai LLM berarti mengirim kode user ke pihak ketiga, dan ada biaya. Fitur penjelasan opsional dengan API key milik user boleh dipertimbangkan setelah v0.4, dengan syarat LLM tidak pernah mengubah severity atau status sebuah Finding.

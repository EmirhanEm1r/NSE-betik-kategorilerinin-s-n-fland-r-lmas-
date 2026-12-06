import os, re, time, subprocess
from collections import Counter
import pandas as pd
import matplotlib.pyplot as plt

os.makedirs("sonuclar", exist_ok=True)

with open("/usr/share/nmap/scripts/script.db", "r", encoding="utf-8") as f:
    satirlar = f.readlines()

betikler = {}
kategori_sayilari = Counter()

for satir in satirlar:
    dosya = re.search(r'filename = "([^"]+)"', satir)
    kat_blok = re.search(r'categories = \{([^}]+)\}', satir)
    if dosya and kat_blok:
        ad = dosya.group(1).replace(".nse", "")
        kategoriler = re.findall(r'"([^"]+)"', kat_blok.group(1))
        betikler[ad] = kategoriler
        for k in kategoriler:
            kategori_sayilari[k] += 1

risk_haritasi = {
    "safe": "Düşük", "discovery": "Düşük", "version": "Düşük",
    "default": "Düşük-Orta", "broadcast": "Düşük-Orta", "external": "Düşük-Orta",
    "auth": "Orta", "malware": "Orta", "vuln": "Orta-Yüksek",
    "intrusive": "Yüksek", "brute": "Yüksek", "fuzzer": "Yüksek",
    "dos": "Çok Yüksek", "exploit": "Çok Yüksek"
}

df_kat = pd.DataFrame([
    {"Kategori": k, "Betik Sayısı": s, "Risk Seviyesi": risk_haritasi.get(k, "Belirsiz")}
    for k, s in kategori_sayilari.most_common()
])
df_kat.to_csv("sonuclar/nse_kategori_istatistik.csv", index=False)

plt.figure(figsize=(10, 5))
plt.barh(df_kat["Kategori"][::-1], df_kat["Betik Sayısı"][::-1], color="#2b6cb0")
plt.xlabel("Betik Sayısı")
plt.title("Nmap NSE Kategorilerine Göre Betik Dağılımı")
plt.tight_layout()
plt.savefig("sonuclar/nse_kategori_dagilimi.png", dpi=150)
plt.close()

hedef = "scanme.nmap.org"
test_betikleri = [
    ("http-title", "80"), ("http-headers", "80"),
    ("ssh-hostkey", "22"), ("ssh2-enum-algos", "22"), ("banner", "22,80")
]

karsilastirma = []
for betik, port in test_betikleri:
    kategoriler = betikler.get(betik, [])
    if "safe" not in kategoriler or "discovery" not in kategoriler:
        continue

    yardim = subprocess.run(["nmap", "--script-help", betik], capture_output=True, text=True).stdout
    with open(f"sonuclar/aciklama_{betik}.txt", "w", encoding="utf-8") as f:
        f.write(yardim)

    t0 = time.time()
    sonuc = subprocess.run(["nmap", "-Pn", "-sT", "-p", port, "--script", betik, hedef], capture_output=True, text=True)
    sure = round(time.time() - t0, 2)

    with open(f"sonuclar/cikti_{betik}.txt", "w", encoding="utf-8") as f:
        f.write(sonuc.stdout)

    karsilastirma.append({
        "Betik": betik, "Port": port, "Kategoriler": ", ".join(kategoriler),
        "Süre (sn)": sure, "Çıktı Satır Sayısı": len(sonuc.stdout.splitlines())
    })

pd.DataFrame(karsilastirma).to_csv("sonuclar/karsilastirma_ozeti.csv", index=False)
print("Analiz tamamlandı.")

# Nmap NSE Betik Kategorilerinin Sınıflandırılması ve Güvenli Keşif Analizi

## Proje Özeti
* **Konu:** NSE (Nmap Scripting Engine) betik kategorilerinin sınıflandırılması
* **Amaç:** Betiklerin amaç ve risk farklarını öğrenmek
* **Yöntem:** Nmap `script.db` veritabanındaki kategori ve açıklamaların incelenmesi; `scanme.nmap.org` üzerinde yalnızca `safe` ve `discovery` kategorilerindeki betiklerin çıktılarının karşılaştırılması

## 1. NSE Kategori Envanteri (Nmap 7.94SVN)
Kurulumda toplam **605 NSE betiği** bulunmakta olup **249 tanesi** hem `safe` hem `discovery` etiketine sahiptir.

![Nmap NSE Kategori Dağılımı](sonuclar/nse_kategori_dagilimi.png)

| Kategori | Betik Sayısı | Risk Seviyesi | Temel Amaç | Hedef Üzerindeki Olası Etki |
| :--- | :---: | :---: | :--- | :--- |
| `safe` | 347 | Düşük | Zarar vermeden bilgi toplama | Standart istekler; yan etkisiz |
| `discovery` | 309 | Düşük | Aktif servis ve yapılandırma keşfi | Hedef sistemden servis bilgisi okuma |
| `intrusive` | 213 | Yüksek | Kaynakları yoğun kullanan agresif tarama | Yüksek trafik ve IDS/IPS alarm riski |
| `default` | 126 | Düşük-Orta | -sC veya -A ile çalışan temel betikler | Çoğunlukla zararsız; log izi bırakabilir |
| `vuln` | 105 | Orta-Yüksek | Bilinen güvenlik açıklarını (CVE) bulma | Eski servislerde kararsızlık riski |
| `brute` | 75 | Yüksek | Servislerde kaba kuvvet parola denemesi | Hesap kilitleme ve IP engeli riski |
| `version` | 46 | Düşük | Servis sürümlerini netleştirme | Banner ve el sıkışma yanıtlarını inceleme |
| `broadcast` | 46 | Düşük-Orta | Yerel ağda yayınla cihaz/servis bulma | Ağ geneline yayın trafiği gönderme |
| `exploit` | 45 | Çok Yüksek | Güvenlik açıklarını aktif istismar etme | Yetkisiz erişim veya sistem kontrolü |
| `auth` | 38 | Orta | Kimlik doğrulama ve anonim erişim testi | Zayıf veya şifresiz giriş kontrolü |
| `external` | 34 | Düşük-Orta | Üçüncü parti servislerden bilgi çekme | Hedef bilgisini dış sunucuya iletme |
| `dos` | 11 | Çok Yüksek | Hizmet aksatma (DoS) zafiyet testi | Hedef servisin yanıt veremez hâle gelmesi |
| `malware` | 10 | Orta | Arka kapı veya zararlı yazılım izi arama | Şüpheli servislere doğrulama paketi |
| `fuzzer` | 3 | Yüksek | Bozuk girdilerle yazılım hatası arama | Servis çökmesi ve beklenmedik davranış |

## 2. Güvenli Keşif Betiklerinin Karşılaştırılması
Taramalar `scanme.nmap.org` (`45.33.32.156`) üzerinde `-Pn -sT` ile gerçekleştirilmiştir.

| Betik | Port | Kategoriler | Süre (sn) | Satır | Elde Edilen Somut Bilgi |
| :--- | :---: | :--- | :---: | :---: | :--- |
| `http-title` | 80 | `default, discovery, safe` | 0.38 | 10 | Web sayfası başlığı: `Go ahead and ScanMe!` |
| `http-headers` | 80 | `discovery, safe` | 0.37 | 18 | `HEAD` isteğiyle `Apache/2.4.7 (Ubuntu)` ve HTTP başlıkları |
| `ssh-hostkey` | 22 | `default, discovery, safe` | 1.06 | 14 | 4 anahtar parmak izi (`DSA-1024`, `RSA-2048`, `ECDSA-256`, `ED25519`) |
| `ssh2-enum-algos` | 22 | `discovery, safe` | 0.25 | 64 | 8 KEX, 4 host key, şifreleme, 19 MAC ve 2 sıkıştırma algoritması |
| `banner` | 22,80 | `discovery, safe` | 10.24 | 11 | Port 22: `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu`; Port 80 yanıt vermedi |

## 3. Teknik Karşılaştırma Bulguları
1. **Aynı portta farklı veri derinliği (`http-title` vs. `http-headers`):** Yaklaşık aynı sürede (`0.38 sn` / `0.37 sn`) `http-title` yalnızca sayfa başlığını getirirken, `http-headers` `HEAD` isteğiyle sunucu sürümünü (`Apache/2.4.7`) ve işletim sistemini (`Ubuntu`) ortaya çıkarmıştır.
2. **Protokol davranışının süreye etkisi (`banner`):** SSH servisi bağlantı anında kendini tanıttığı için Port 22 anında yanıt vermiş; istemciden istek bekleyen HTTP (Port 80) zaman aşımına kadar beklediği için tarama `10.24 sn` sürmüştür.
3. **Kriptografik keşif yoğunluğu (`ssh2-enum-algos` vs. `ssh-hostkey`):** `ssh2-enum-algos` `0.25 sn` içinde 64 satırlık algoritma listesi üretirken, `ssh-hostkey` 4 farklı anahtar parmak izini doğrulamıştır.
4. **Zafiyet taraması olmadan risk tespiti:** `vuln` veya `intrusive` betikleri çalıştırılmadan bile eski sürümler (`Apache/2.4.7`, `OpenSSH_6.6.1p1`), zayıf `1024-bit DSA` anahtarı ve güncel standartlarda önerilmeyen `diffie-hellman-group1-sha1`, `arcfour`, `3des-cbc`, `blowfish-cbc`, `hmac-md5` algoritmaları tespit edilmiştir.

## 4. Çalıştırma
```bash
sudo apt-get install -y nmap
pip install pandas matplotlib
python3 nse_analiz.py
```

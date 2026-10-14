# logsiren

Web sunucusunun erişim loglarını (Apache, Nginx, IIS) okuyup saldırı
denemelerini bulan bir komut satırı aracı. Hangi IP adresinin ne denediğini,
ne zaman denediğini ve sunucunun hangi saldırıya "başarılı" cevap verdiğini
gösterir.

Log dosyaları binlerce satır oluyor ve gözle bakınca saldırılar normal
trafiğin içinde kayboluyor. Bu araç onları ayırıp IP adresine göre topluyor.

![örnek rapor](docs/ornek-rapor.png)

## Kurulum

```
pip install git+https://github.com/Buketmy/logsiren
```

Python 3.9 ve üstü yeterli, başka paket gerekmiyor.

## Kullanım

```
logsiren /var/log/nginx/access.log
logsiren access.log access.log.1 access.log.2.gz
logsiren access.log --html rapor.html
logsiren access.log --json
logsiren access.log --top 25 --lang en
```

En az bir IP yüksek riskli çıkarsa çıkış kodu 1, çıkmazsa 0 olur.

## Neleri buluyor

Tek tek isteklerde:

- SQL enjeksiyonu (UNION SELECT, OR 1=1, SLEEP, information_schema)
- XSS denemeleri (script etiketi, onerror, javascript:)
- Dizin dışına çıkma (../../etc/passwd, win.ini, php://)
- Komut çalıştırma (;cat, $(id), cmd.exe)
- Log4Shell ve Shellshock
- .env, .git, yedek dosyaları ve veritabanı dökümü arama
- Yönetim paneli arama (wp-admin, phpmyadmin)
- sqlmap, nikto, gobuster, nuclei gibi tarama araçları

Aynı IP'nin zaman içindeki davranışında:

- Şifre deneme: 10 dakika içinde 10 ya da daha fazla giriş isteği
- Dizin taraması: 5 dakika içinde 20 ya da daha fazla farklı sayfada 404
- Aşırı istek: bir dakikada 300'den fazla istek

Saldırı isteklerine 2xx cevap verilmişse (örneğin `/.env` 200 döndüyse) bunları
ayrıca listeler, çünkü o istek işe yaramış olabilir.

Saldırganların iki kez URL kodlama hilesine karşı istekleri iki kez çözerek
bakar. Log satırlarındaki kontrol karakterlerini temizler, böylece logun
içine gömülmüş terminal kodları ekranı bozamaz.

## Örnek

`samples/access.log` içinde bir günlük uydurma bir e-ticaret sitesi logu var.
İçinde normal ziyaretçiler ve beş farklı saldırgan bulunuyor.

```
logsiren samples/access.log
```

## Test

```
pip install pytest
pytest
```

## Not

Desenlere dayanır, her saldırıyı yakalayamaz ve nadiren normal bir isteği de
işaretleyebilir. Sonuçlar nereye bakman gerektiğini gösterir, son kararı
log satırlarına bakarak sen ver.

## English

logsiren reads Apache, Nginx and IIS access logs, finds attack attempts
(SQL injection, XSS, path traversal, command injection, Log4Shell, scanners,
password guessing, directory scans) and groups them by IP address. Requests
that got a 2xx answer are listed separately. Use `--lang en` for an English
report.

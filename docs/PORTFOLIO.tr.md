# Kayıtlı raporları birlikte inceleme
[English](PORTFOLIO.md)

Aynı projeye ait en az iki denetimin kimliğini seç. Eklentinin oluşturduğu geçmişi
kaynak kurulumundan okumak için gerekirse `KALKAN_RUNS_DIR` değişkenini raporların
bulunduğu ana klasöre ayarla. `kalkan run history` denetim kimliklerini listeler.

```sh
kalkan run portfolio ILK_RUN IKINCI_RUN --html --lang tr > birlesik.html
kalkan run portfolio ILK_RUN IKINCI_RUN --template > kararlar.json
kalkan run portfolio ILK_RUN IKINCI_RUN --review kararlar.json --html --lang tr > incelenmis.html
```

Komut `report/summary.json` ve `report/findings.json` dosyalarını okur. Hedef projeyi açmaz,
model çağırmaz ve önceki denetimleri değiştirmez. Eksik, geçersiz veya sayıları tutarsız
raporda durur. Kısmi kapsam uyarıları korunur.

## Gruplamayı düzenleme

İlk gruplama aynı parmak izini taşıyan bulguları birleştirir. Bağımsız projelerde benzer
dosyalar olabilir. Dosya taşıma da aynı sorunun iki kez görünmesine yol açabilir.
Her grubun altında kaynak denetim ve bulgu kimliklerini kontrol et. Önceki raporda başka
kayda katılmış tekrarlar yeniden sayılmaz. En az bir doğrulanmış kayıt varsa grup doğrulanmış
sayılır. Diğer gruplar bekleyen ve reddedilen olarak ayrılır. Farklı kararlar görünür kalır.

`kararlar.json` dosyasını denetlenen projenin dışında ve gizli tut. `assignments` içindeki
`RUN_ID/BULGU_ID` anahtarları tek tek kayıtları belirtir. Birleştirmek istediğin kayıtlara
aynı grup adını ver. Ayırmak için farklı bir ad kullan. Grup adı en çok 80 karakterdir.
İngilizce harf veya rakamla başlar. Nokta, alt çizgi ve kısa çizgi de kullanabilirsin.
Boşalan grupların kararlarını sil. Varsayılan gruplar için `--review` seçeneğini kaldır.
Bir karar dosyasını okurken çıktıyı aynı dosyaya yönlendirme.

## Sorumlu ve karar takibi

`decisions` içinde grup adına karşılık aşağıdaki gibi bir karar girebilirsin.

```json
{
  "owner": "platform",
  "state": "accepted",
  "reason": "Sonraki sürüm toplantısında tekrar değerlendirilecek",
  "review_on": "2027-01-15"
}
```

Varsayılan durum `open`. `in_progress`, `accepted` ve `fixed` için sorumlu ve gerekçe gerekli.
Risk kabulünde yeniden değerlendirme tarihi de zorunlu. Bu tarih yerel takvime göre
geldiğinde karar inceleme bekler. `fixed` için doğrulamayı yaptığın denetimin kimliğini
`verified_run` alanına yaz. En son denetim değişirse, kısmi veya yarım kalırsa ya da kayıt
yeniden görünürse karar tekrar incelemeye açılır. Kararlar geçmişteki sayıları değiştirmez.

## Sürümler arasında değişiklikler

`kalkan run portfolio ESKI_RUN YENI_RUN --review kararlar.json --ci` komutunu yalnız
aynı kapsamın ardışık sürümleri için kullan. Sıra eskiden yeniye olmalı. Son iki denetim
karşılaştırılır. Önceki denetimler yeniden ortaya çıkan grupları belirlemeye yardım eder.
Kapsam eksikse, yeni veya tekrar görülen bir kayıt varsa, kararın süresi dolmuşsa veya kaybolan
kaydın düzeltmesi doğrulanmamışsa çıkış kodu 1 olur. Çıktı JSON biçimindedir.
Eksik kapsam nedeniyle kaybolan kayıt `unassessed` olarak kalır.

## Süre ve kullanım tahmini

`kalkan run history --filter shop --estimate deep --json` seçtiğin profil ve denetim
kimliği metnine göre geçmiş etkin süre, token ve tahmini maliyeti özetler. Benzer büyüklükteki
işleri seç. Her ölçüm için en az iki kayıt gerekli. Kısmi kapsam sayısı ayrıca gösterilir.
Eksik token veya ücret bilgisi o hesaplamaya katılmaz. Son ölçümün önceki en az iki örneğin
ortancasından farkı `last_minus_prior_median` alanında verilir. Eski raporların tur bilgisi
eksik olabilir. Maliyet tahminini sağlayıcının faturasıyla karşılaştır.

## Kalite ölçümü

`kalkan run portfolio RUN_A RUN_B RUN_C --benchmark etiketler.json` ile aynı commit, kapsam
ve ayarlardaki bağımsız tekrarları karşılaştır. Etiket dosyasındaki anahtarlar grup kimlikleri,
değerler insan değerlendirmesidir. Örnek bir dosya `{"sorun-1": true, "yanlis-alarm": false}`
olabilir. Özel gruplar için `--review` da kullan. Hiçbir denetimin bulamadığı bilinen sorunları
da etiketle. Yalnız doğrulanmış gruplar tahmin sayılır. Etiketsiz tahminler isabet oranına
katılmaz. Yakalama oranı tüm pozitif etiketleri içerir. Kararlılık, doğrulanmış kümelerin
kesişiminin birleşimine oranıdır. Payda boşsa değer `null` olur.

## Paylaşılabilir özet

`kalkan run portfolio ILK_RUN IKINCI_RUN --review kararlar.json --share --lang tr > ozet.html`
yalnız sayıları, kapsam sınırlarını, tarihi ve raporu üreten motorun sürümünü içeren bir sayfa
oluşturur. Denetim kimlikleri, dosya yolları, başlıklar, kanıtlar, sorumlular, gerekçeler ve
maliyetler dışarıda kalır. İç kullanım için üretilen `--html` ve JSON dosyaları hassas bilgi
içerebilir. Komut hiçbir dosyayı göndermez.

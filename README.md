# PDF-potpisivanje
macOS aplikacija za PDF potpisivanje

Uz pomoć AI sam razvio aplikaciju za potpisivanje koja koriste postojeće instalacije Certilia i SafeNet middleware. Ovu nativnu aplikaciju za macOS još uvijek razvijam i testiram (zasad uspješno samo na hrvatskoj eOI i FINA USB). Xcode projekt je zasad samo postavljen za kompiliranje aplikacije za macOS 27.

Preporuka je da se aplikacija zatvori nakon izmjene potpisnog uređaja kako se ne bi unio pogrešan PIN.

<img width="672" height="624" alt="macOS GUI" src="https://github.com/user-attachments/assets/647d36bd-a463-4db2-acd4-01a47276633d" />

Potpisivanje PDF se izvodi lokalno na oračunalu, jedina online komunikacija je s TSA serverima za vremenski pečat u EU kako bi potpis bio validan i nakon istjeka potpisnog certifikata. Serveri su javno dostupni uz manja ograničenja i rotiraju se ovisno o dostupnosti (TSA vladini serveri Belgija "tsa.belgium.be", Španjolska "tss.accv.es" i Litva "tsa.baltstamp.lt").


Aplikacija ni na koji način ne modificira dylib datoteke iz postojećih Certilia i SafeNet instalacija već ih samo koristi za komunikaciju s uređajem na kojem je spremljen certifikat. Pošto mora koristiti te vanjske dylib datoteke aplikacije nije izolirana u SandBox.


Potpisani PDF dokumenti mogu imati nevidljivi kvalificirani potpis ili se on dodaje na zasebno umetnutoj stranici.

Potpisani PDF dokumenti uredno prolaze sve validacije na e-Građani i u Acrobat Reader.


U kompiliranoj aplikaciji se uključuju biblioteke trećih strana koje su otvorenog koda, ali imaju različite licence navedene u ThirdPartyLicenses.txt

Za razvoj i kompilaciju je uz Xcode potrebno na macOS instalirati dodatne pakete kroz Homebrew:

```brew install podofo openssl@3 opensc dylibbundler```


Middleware za Certilia i SafeNet se može preuzeti na službenim web stranicama:

```https://www.certilia.com/preuzimanja```

```https://www.fina.hr/finadigicert/programska-podrska-i-preuzimanje-certifikata```

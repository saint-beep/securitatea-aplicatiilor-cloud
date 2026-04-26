# Simulare de Atac Brute-Force cu Apărare Adaptivă

**Materia:** Securitatea Aplicațiilor Cloud  
**Tema:** Simulare de Atac Brute-Force cu Apărare Adaptivă

Aplicația simulează un atac de tip brute-force asupra unui formular de login și demonstrează cum diferite mecanisme de apărare îl pot încetini sau bloca complet. Serverul (`server.py`) expune un endpoint de autentificare cu apărări configurabile în timp real dintr-un panou de control web. Atacatorul (`attacker.py`) rulează din terminal și poate testa fiecare apărare individual sau printr-un benchmark automat cu 8 scenarii.

---

## Cerințe

- Python 3.8+
- Pachetele din `requirements.txt`:

```
flask
Pillow
requests
easyocr
```

Instalare:

```bash
pip install -r requirements.txt
```

> **Notă:** `easyocr` e folosit doar de `attacker.py` pentru modul CAPTCHA solver și la prima rulare descarcă un model de aproximativ 100MB.

---

## Pornire rapidă

**1. Serverul:**
```bash
python server.py
```
Serverul pornește la `http://localhost:5000`. Pagina de login include în dreapta un panou de control complet: activare/dezactivare apărări, configurare praguri, log în timp real cu fiecare tentativă de autentificare și statusul IP-ului curent. Credențialele implicite sunt `useradmin` / `admin`.

**2. Atacatorul:**
```bash
python attacker.py
```
La pornire apare un meniu cu 3 opțiuni: atac simplu, atac cu CAPTCHA solver automat, sau benchmark.

---

## Apărări implementate

### Delay progresiv

La fiecare greșeală de parolă, serverul impune o perioadă de așteptare înainte de a accepta următoarea cerere. Așteptarea crește progresiv cu fiecare tentativă eșuată: dacă configurația de bază e 2 secunde după 3 greșeli, la a 4-a greșeală va fi 2s, la a 5-a 4s, la a 6-a 6s și tot așa. Un atacator care încearcă să trimită cereri mai repede decât permite delay-ul primește un răspuns HTTP 429 Too Many Requests [1] și cererea nu e procesată. Pragul de start și durata de bază sunt configurabile din panou.

### Lockout

După un număr configurat de greșeli consecutive, IP-ul este blocat complet pentru o perioadă de timp. Durata de blocare se înmulțește cu fiecare rundă de greșeli: dacă prima blocare e 30 de secunde, a doua va fi 60s, a treia 90s și tot așa. Asta face atacurile de tip brute-force extrem de lente chiar dacă atacatorul are răbdare să aștepte fiecare timeout. Numărul de greșeli înainte de blocare și durata de bază sunt configurabile din panou.

### CAPTCHA

Când CAPTCHA e activat, fiecare cerere de autentificare trebuie să fie însoțită de rezolvarea unui cod vizual generat de server. Codul e o imagine PNG generată local cu Pillow, conținând 5 caractere colorate, rotite și suprapuse peste zgomot de fundal. Un script automat de atac nu poate rezolva CAPTCHA fără un solver de tip OCR, ceea ce crește semnificativ costul fiecărei tentative. Token-ul CAPTCHA expiră după 2 minute și e de unică folosință.

### Geo-blocking

Permite blocarea cererilor provenite din anumite IP-uri sau intervale de IP-uri. Poți adăuga un IP complet (ex. `1.1.1.1`) sau un prefix (ex. `185.220`) care va bloca automat toate adresele care încep cu acel șir. Orice cerere de la un IP blocat este respinsă înainte de a se verifica parola. Pe lângă blocarea manuală, există un mecanism de tip fail2ban: dacă un IP acumulează un număr configurat de greșeli, e adăugat automat în lista blocată. Geo-blocking e o apărare preventivă, deci nu oferă nicio șansă de autentificare IP-urilor blocate, spre deosebire de delay sau lockout care dau un număr de încercări înainte să acționeze.

### Mod Auto

Modul Auto monitorizează în timp real numărul de autentificări eșuate și escaladează apărările automat, fără intervenție manuală. Funcționează pe 3 niveluri:

- **Nivel 1** (delay progresiv): se activează când un singur IP depășește pragul de greșeli per IP, sau când totalul greșelilor din ultimul minut depășește pragul global
- **Nivel 2** (lockout): se activează când un IP persistă după delay
- **Nivel 3** (geo-block): se activează când un IP continuă să atace chiar și după lockout

Există două profiluri predefinite:

**Mod Agresiv:** pentru aplicații cu date sensibile. Delay se activează după 3 greșeli de la același IP, CAPTCHA după 10 greșeli total, lockout după 5 greșeli de la același IP, geo-block după 15.

**Mod Ușor:** pentru aplicații generale. Delay se activează după 10 greșeli de la același IP, CAPTCHA după 20 greșeli total, lockout după 100, geo-block după 200. Pragul de 100 de greșeli pentru lockout e inspirat din recomandarea NIST SP 800-63B [2] care sugerează limitarea tentativelor eșuate la maximum 100 pe o perioadă dată.

Dacă nu mai există activitate suspectă o perioadă, apărările se resetează automat.

---

## Benchmark

Opțiunea 3 din meniul `attacker.py` rulează automat 8 scenarii unul după altul, fiecare cu o altă combinație de apărări active. Între scenarii, serverul e resetat complet la starea inițială. Scenariile testate sunt: fără apărare, delay, lockout, CAPTCHA fără solver, CAPTCHA cu solver easyOCR, geo-block, mod auto agresiv și mod auto ușor. Parola corectă se află pe poziția 16 din lista de 30 de credențiale folosită în benchmark (`wordlist_benchmark.txt`). La final e afișat un rezumat cu numărul de încercări, cereri întârziate, cereri blocate și rezultatul fiecărui scenariu.

Valorile folosite în benchmark sunt cele implicite: delay după 3 greșeli cu 2 secunde bază, lockout după 5 greșeli cu 30 de secunde bază, geo-block fail2ban după 10 greșeli. Rezultatele sunt dinamice și pot varia ușor între rulări, dar rămân apropiate de valorile din screenshot.

![Benchmark rezultate](img/benchmark_rezultate.png)

---

## Relevanța față de securitatea cloud

Brute-force pe endpoint-uri de autentificare e unul dintre cele mai frecvente atacuri pe servicii expuse în cloud. Spre deosebire de un server tradițional dintr-o rețea internă, o aplicație cloud e accesibilă 24/7 de oriunde, ceea ce înseamnă că atacurile automate sunt norma, nu excepția.

Implementarea de față ridică și o problemă specifică mediilor cloud: apărările bazate pe rate limiting per IP sunt stocate în memorie. Asta funcționează pe o singură instanță, dar într-un deployment cloud cu mai multe instanțe în spatele unui load balancer, fiecare instanță are propria memorie izolată. Un atacator care trimite cereri distribuite între instanțe nu atinge niciodată pragul de blocare pe niciuna dintre ele. Soluția standard în cloud pentru această problemă e un cache partajat (ex. Redis) care centralizează starea de rate limiting între instanțe.

Un alt aspect specific cloud este comportamentul headerului X-Forwarded-For: în spatele unui load balancer sau CDN, IP-ul real al clientului nu mai vine din conexiunea TCP directă, ci din acest header. Configurarea corectă a proxy-ului de încredere e esențială pentru ca apărările per IP să funcționeze corect.

---

## Limitări

Apărările implementate funcționează bine împotriva unui atacator individual, dar au limitele lor. Un atacator care rulează cererile prin proxy-uri sau VPN-uri cu IP-uri diferite poate evita rate limiting-ul per IP, deoarece niciun IP nu atinge pragul de blocare. CAPTCHA-ul generat local poate fi trecut cu un solver OCR, lucru demonstrat chiar în benchmark. Geo-blocking și lockout-ul pot afecta și utilizatori legitimi care împart același IP public cu un atacator, ceea ce în rețele partajate (ex. universitate, birou, același router) e un scenariu realist.

---

## De ce am ales pragurile

Am ales pragul de 5 greșeli pentru lockout pentru că în mod normal când greșesc o parolă o greșesc de 2-3 ori maxim. La a 4-a deja știu că nu o știu și mă duc la reset. 5 mi s-a părut o marjă ok pentru un utilizator normal, fără să fie prea generos pentru un atacator. Delay-ul l-am setat să înceapă de la 3 greșeli în profilul agresiv tocmai ca să încetinească atacul înainte să ajungă la lockout. CAPTCHA-ul am ales să apară mai târziu, după 10 greșeli total, pentru că e deranjant pentru un utilizator real și nu are sens să îl ceri de la prima greșeală. Pentru modul Ușor am ridicat toate pragurile semnificativ, delay la 10 greșeli, CAPTCHA la 20, lockout la 100, pentru că pe o aplicație obișnuită un utilizator care greșește parola de câteva ori e mai probabil să fie distrat decât să fie un atacator. Geo-block-ul l-am lăsat cel mai sus intenționat, la 15 în agresiv și 200 în ușor, pentru că e cea mai drastică apărare, odată blocat un IP, utilizatorul nu mai poate face nimic, nici măcar reset de parolă.

Pentru toate apărările am lăsat pragurile configurabile din panou, tocmai pentru că nu există o valoare universal corectă. Depinde de tipul aplicației, de utilizatori, de cât de sensibile sunt datele. Nu am vrut să impun valori fixe în cod când decizia asta ar trebui să aparțină celui care deployează aplicația.

Cele două profiluri din modul Auto au venit din aceeași logică: nu poți trata un site de banking la fel ca un forum. Pe banking aș vrea să fiu blocat repede chiar dacă mă enervează, pe un site obișnuit prefer să am mai multe șanse înainte să fiu tratat ca suspect. Modul Auto în sine l-am adăugat pentru că mi s-a părut cel mai realist, îl activezi o dată din panou și după aia se ocupă singur, fără să mai intervii la fiecare atac.

---

## Surse

[1] Nottingham, M. & Fielding, R., Additional HTTP Status Codes, RFC 6585, IETF, 2012. https://datatracker.ietf.org/doc/html/rfc6585

[2] NIST, Digital Identity Guidelines, SP 800-63B, 2017. https://pages.nist.gov/800-63-3/sp800-63b.html

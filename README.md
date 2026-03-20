# Симуляція TLS/SSL Handshake через 3D Hypercube мережу

Симуляція протоколу TLS/SSL handshake у розподіленій мережі на основі 3D гіперкуба (8 вузлів). Реалізовано повний потік рукостискання, обмін сертифікатами X.509 через окремий CA, маршрутизацію по гіперкубу з обмеженням розміру пакетів та захищену передачу даних (чат і файли).

## Архітектура

```
┌─────────────────────────────────────────────────┐
│                  Main Thread                     │
│  ┌───────────┐  ┌──────────────┐  ┌───────────┐ │
│  │    CLI    │  │ HypercubeRouter│  │ Orchestrator│ │
│  └───────────┘  └──────────────┘  └───────────┘ │
│         │              │                │        │
│         ▼              ▼                ▼        │
│  ┌──────────────────────────────────────────┐   │
│  │          Worker Threads (postMessage)     │   │
│  └──────────────────────────────────────────┘   │
└─────┬──────┬──────┬──────┬──────┬──────┬────────┘
      │      │      │      │      │      │
      ▼      ▼      ▼      ▼      ▼      ▼
   Node 0  Node 1  ...  Node 7    CA Worker
```

- **8 вузлів** (`worker_threads`) — утворюють 3D гіперкуб (вузли 0–7)
- **1 CA worker** — окрема сутність для підпису та перевірки сертифікатів
- **Main thread** — оркестрація, маршрутизація пакетів між воркерами, CLI
- **Без зовнішніх залежностей** — лише вбудовані модулі Node.js (`crypto`, `worker_threads`, `readline`)

## Топологія 3D гіперкуба

Кожен вузол представлений 3-бітовим числом. Сусіди — вузли, що відрізняються рівно на 1 біт:

```
    0 (000) ──── 1 (001)
    │  \          │  \
    │   4 (100)───│──5 (101)
    │   │         │   │
    2 (010)────3 (011)│
     \  │        \ │  │
      6 (110)────7 (111)
```

| Вузол | Двійковий | Сусіди    |
|-------|-----------|-----------|
| 0     | 000       | 1, 2, 4   |
| 1     | 001       | 0, 3, 5   |
| 2     | 010       | 3, 0, 6   |
| 3     | 011       | 2, 1, 7   |
| 4     | 100       | 5, 6, 0   |
| 5     | 101       | 4, 7, 1   |
| 6     | 110       | 7, 4, 2   |
| 7     | 111       | 6, 5, 3   |

### Маршрутизація (XOR Greedy Routing)

Для переходу від вузла `A` до вузла `B`:
1. Обчислити `XOR = A ⊕ B`
2. Знайти молодший встановлений біт у `XOR`
3. Інвертувати цей біт у поточному вузлі → отримати наступний хоп
4. Повторювати до досягнення цілі

Максимум 3 хопи для будь-якої пари вузлів.

**Приклад:** Node 2 → Node 4
```
2 (010) ⊕ 4 (100) = 110 → молодший біт = 010 → 010 ⊕ 010 = 000 (Node 0)
0 (000) ⊕ 4 (100) = 100 → молодший біт = 100 → 000 ⊕ 100 = 100 (Node 4)
Маршрут: 2 → 0 → 4 (2 хопи)
```

## Фрагментація пакетів

Максимальний розмір payload одного пакета — **256 байт**. Повідомлення, що перевищують цей ліміт, розбиваються на фрагменти з єдиним UUID. Приймаюча сторона збирає всі фрагменти за UUID і обробляє повідомлення лише коли всі фрагменти отримані.

| Повідомлення          | Типовий розмір | Фрагментів |
|-----------------------|----------------|------------|
| ClientHello           | ~80 байт       | 1          |
| ServerHello + Cert    | ~1200 байт     | 5          |
| Premaster (RSA-2048)  | ~400 байт      | 2          |
| Finished              | ~150 байт      | 1          |
| Chat (коротке)        | ~200 байт      | 1          |
| File (середній)       | ~600 байт      | 3          |

## TLS Handshake — повний потік

```
  Client (Node A)                    Server (Node B)                   CA Worker
       │                                   │                              │
       │──── ClientHello ────────────────►│                              │
       │     (clientRandom 32B)            │                              │
       │                                   │                              │
       │◄──── ServerHello + Certificate ──│                              │
       │      (serverRandom 32B + X.509)   │                              │
       │                                   │                              │
       │──── CERT_VERIFY_REQ ──────────────────────────────────────────►│
       │     (сертифікат Node B)           │                              │
       │◄──── CERT_VERIFY_RES ─────────────────────────────────────────│
       │     (valid: true/false)           │                              │
       │                                   │                              │
       │──── Premaster ──────────────────►│                              │
       │     (48B secret, RSA-2048 enc)    │                              │
       │                                   │                              │
       │                          Derive session keys (HKDF):            │
       │                          AES key (32B) + HMAC key (32B) + IV (16B)
       │                                   │                              │
       │◄──── Finished ──────────────────│                              │
       │     (AES-256-CBC encrypted)       │                              │
       │                                   │                              │
       │  Derive session keys (HKDF)       │                              │
       │  Verify server Finished           │                              │
       │                                   │                              │
       │──── Finished ──────────────────►│                              │
       │     (AES-256-CBC encrypted)       │                              │
       │                                   │                              │
       │◄═══════ ESTABLISHED ════════════►│                              │
```

### Деталі кожного кроку

1. **ClientHello**: Клієнт генерує 32-байтовий випадковий `clientRandom` та надсилає серверу
2. **ServerHello**: Сервер генерує свій 32-байтовий `serverRandom`, надсилає його разом зі своїм сертифікатом X.509 (підписаним CA)
3. **Перевірка сертифіката**: Клієнт надсилає отриманий сертифікат до CA worker. CA перевіряє RSA підпис і повертає результат (valid/invalid)
4. **Premaster Exchange**: Клієнт генерує 48-байтовий premaster secret, шифрує його публічним RSA-2048 ключем сервера (з сертифіката)
5. **Derivation**: Обидві сторони обчислюють сесійні ключі через HKDF(clientRandom + serverRandom + premasterSecret) → AES key (32B) + HMAC key (32B) + IV (16B)
6. **Finished**: Обмін повідомленнями `Finished`, зашифрованими AES-256-CBC з отриманими ключами, для підтвердження
7. **Established**: Симетричний канал готовий до передачі даних

## Потік чату (Chat Flow)

Команда: `chat <src> <dst> <message>`

```
Користувач вводить: chat 2 4 hello

  Node 2 (Client)              Router              Node 4 (Server)
       │                          │                       │
       │  1. Перевірка: чи є      │                       │
       │     TLS сесія з Node 4?  │                       │
       │     НІ → зберегти        │                       │
       │     повідомлення в чергу  │                       │
       │                          │                       │
       ╠══════════════════════════════════════════════════╗
       ║  TLS HANDSHAKE (автоматично, якщо сесії немає)  ║
       ║  ClientHello → ServerHello → CertVerify →       ║
       ║  Premaster → Finished → ESTABLISHED             ║
       ╚══════════════════════════════════════════════════╝
       │                          │                       │
       │  2. Сесія ESTABLISHED    │                       │
       │     → обробка черги      │                       │
       │                          │                       │
       │  3. Формування payload:  │                       │
       │     {                    │                       │
       │       appType: "CHAT",   │                       │
       │       data: {            │                       │
       │         from: 2,         │                       │
       │         message: "hello" │                       │
       │       }                  │                       │
       │     }                    │                       │
       │                          │                       │
       │  4. Шифрування:          │                       │
       │     AES-256-CBC(payload) │                       │
       │     → ciphertext         │                       │
       │     HMAC-SHA256(cipher)  │                       │
       │     → hmac               │                       │
       │                          │                       │
       │  5. Фрагментація:       │                       │
       │     якщо > 256 байт     │                       │
       │     → розбити на частини │                       │
       │                          │                       │
       │──── APP_DATA ──────────►│                       │
       │                          │──── forwarding ─────►│
       │                          │  (2→0→4, XOR routing) │
       │                          │                       │
       │                          │                 6. Збірка фрагментів
       │                          │                 7. Перевірка HMAC
       │                          │                 8. Дешифрування AES
       │                          │                 9. Парсинг payload
       │                          │                10. Виведення:
       │                          │                    "Received chat
       │                          │                     from Node 2:
       │                          │                     hello"
```

### Покроково для `chat 2 4 hello`:

1. **Перевірка сесії**: Node 2 перевіряє, чи є встановлена TLS сесія з Node 4. Якщо ні — повідомлення додається в чергу `pendingMessages`, і автоматично ініціюється handshake
2. **TLS Handshake**: Повний цикл рукостискання (описаний вище). Після встановлення сесії callback `onEstablished` обробляє чергу
3. **Серіалізація**: Повідомлення обгортається у структуру `AppDataPayload` з полем `appType: "CHAT"`
4. **Шифрування**: Серіалізований JSON шифрується AES-256-CBC з сесійним ключем, потім обчислюється HMAC-SHA256 від ciphertext
5. **Фрагментація**: Якщо зашифрований payload > 256 байт — розбивається на фрагменти з єдиним UUID
6. **Маршрутизація**: Пакети передаються через main thread router по гіперкубу: `2 (010) → 0 (000) → 4 (100)`
7. **Збірка**: Node 4 збирає всі фрагменти через `PacketReassembler`
8. **Верифікація**: Перевірка HMAC для гарантії цілісності
9. **Дешифрування**: AES-256-CBC дешифрування з тим самим сесійним ключем
10. **Відображення**: Парсинг JSON → виведення повідомлення у лог

## Потік передачі файлу (File Transfer Flow)

Команда: `file <src> <dst> <text>` або автоматична демонстрація

```
Користувач вводить: file 3 5 "Вміст файлу для передачі"

  Node 3 (Client)              Router              Node 5 (Server)
       │                          │                       │
       │  1. Перевірка TLS сесії  │                       │
       │     НІ → черга + handshake                       │
       │                          │                       │
       ╠══════════════════════════════════════════════════╗
       ║  TLS HANDSHAKE (автоматично)                    ║
       ║  Маршрут: 3 (011) → 1 (001) → 5 (101)          ║
       ╚══════════════════════════════════════════════════╝
       │                          │                       │
       │  2. Сесія ESTABLISHED    │                       │
       │                          │                       │
       │  3. Формування payload:  │                       │
       │     {                    │                       │
       │       appType: "FILE",   │                       │
       │       data: {            │                       │
       │         from: 3,         │                       │
       │         fileName:        │                       │
       │           "sample.txt",  │                       │
       │         content:         │                       │
       │           "<base64>"     │                       │
       │       }                  │                       │
       │     }                    │                       │
       │                          │                       │
       │  4. Шифрування:          │                       │
       │     AES-256-CBC + HMAC   │                       │
       │                          │                       │
       │  5. Фрагментація:       │                       │
       │     ~600B → 3 фрагменти │                       │
       │     (UUID: abc-123)      │                       │
       │                          │                       │
       │── APP_DATA frag 1/3 ───►│                       │
       │── APP_DATA frag 2/3 ───►│── forwarding ───────►│
       │── APP_DATA frag 3/3 ───►│  (3→1→5)             │
       │                          │                       │
       │                          │                 6. Збірка 3 фрагментів
       │                          │                    за UUID abc-123
       │                          │                 7. Перевірка HMAC
       │                          │                 8. Дешифрування AES
       │                          │                 9. Декодування base64
       │                          │                    → оригінальний вміст
       │                          │                10. Виведення:
       │                          │                    "Received file
       │                          │                     sample.txt from
       │                          │                     Node 3 (275 bytes)"
```

### Відмінності від чату:

| Аспект | Chat | File Transfer |
|--------|------|---------------|
| `appType` | `"CHAT"` | `"FILE"` |
| Дані | `{ from, message }` | `{ from, fileName, content }` |
| Кодування вмісту | UTF-8 рядок | Base64 (для бінарної безпеки) |
| Типовий розмір | ~200 байт, 1 фрагмент | ~600+ байт, 3+ фрагментів |
| На приймальній стороні | Виводить текст повідомлення | Виводить ім'я файлу та розмір |

Обидва потоки використовують **однаковий механізм шифрування** (AES-256-CBC + HMAC) та **однаковий тип пакета** (`APP_DATA`). Різниця лише у структурі payload всередині зашифрованого повідомлення.

---

## Теоретична частина

### Протокол TLS/SSL

**Transport Layer Security (TLS)** — криптографічний протокол, що забезпечує конфіденційність та цілісність даних між двома сторонами комунікації. TLS є наступником SSL (Secure Sockets Layer).

**Основні версії:**
- SSL 3.0 (1996) — застарілий, вразливий (POODLE)
- TLS 1.0 (1999) — на базі SSL 3.0, додано HMAC замість MAC
- TLS 1.2 (2008) — підтримка AEAD шифрів, SHA-256
- TLS 1.3 (2018) — спрощений handshake (1-RTT), видалено застарілі алгоритми

**Етапи TLS Handshake (спрощена модель, реалізована у проєкті):**

1. **ClientHello** — клієнт надсилає випадкове число (`clientRandom`) та список підтримуваних алгоритмів
2. **ServerHello** — сервер обирає алгоритми, надсилає `serverRandom` та свій сертифікат X.509
3. **Перевірка сертифіката** — клієнт верифікує підпис сертифіката через Certificate Authority (CA)
4. **Key Exchange** — клієнт генерує `premasterSecret`, шифрує публічним ключем сервера (RSA) та надсилає
5. **Key Derivation** — обидві сторони обчислюють сесійні ключі з `clientRandom + serverRandom + premasterSecret`
6. **Finished** — обмін зашифрованими повідомленнями для підтвердження коректності ключів
7. **Application Data** — захищений канал встановлено, дані шифруються симетричним ключем

### Криптографічні примітиви

#### RSA (Rivest–Shamir–Adleman)

Асиметричний алгоритм шифрування, заснований на складності факторизації великих чисел. У проєкті використовується RSA-2048 для двох цілей:
- **RSA-OAEP** — шифрування premaster secret (клієнт → сервер)
- **RSA з SHA-256** — цифровий підпис сертифікатів (CA підписує, клієнт перевіряє)

#### AES-256-CBC (Advanced Encryption Standard)

Симетричний блоковий шифр із 256-бітним ключем у режимі CBC (Cipher Block Chaining). Кожен блок відкритого тексту XOR-ується з попереднім блоком шифротексту перед шифруванням, що забезпечує залежність кожного блоку від усіх попередніх.

#### HMAC-SHA256 (Hash-based Message Authentication Code)

Код автентифікації повідомлень на основі хеш-функції SHA-256. Забезпечує **цілісність** та **автентичність** даних — отримувач може переконатися, що повідомлення не було змінено під час передачі. У проєкті HMAC обчислюється від шифротексту (Encrypt-then-MAC).

#### HKDF (HMAC-based Key Derivation Function)

Функція виведення ключів на основі HMAC (RFC 5869). Перетворює вхідний ключовий матеріал (IKM) на один або кілька криптографічно стійких ключів. У проєкті з `clientRandom + serverRandom + premasterSecret` виводяться три ключі: AES key (32B), HMAC key (32B), IV (16B).

### Сертифікати X.509 та роль CA

**X.509** — стандарт формату сертифікатів відкритого ключа (RFC 5280). Сертифікат зв'язує ідентичність (subject) з публічним ключем і підписується довіреною третьою стороною — **Certificate Authority (CA)**.

Структура сертифіката у проєкті:
- `subject` — ідентифікатор вузла (наприклад, "Node 3")
- `issuer` — ім'я CA ("HypercubeCA")
- `serial` — унікальний номер (UUID)
- `validFrom` / `validTo` — термін дії
- `publicKey` — публічний RSA-2048 ключ вузла (PEM)
- `signature` — RSA-SHA256 підпис CA

**Роль CA:** CA — єдина довірена сутність, яка видає та перевіряє сертифікати. Кожен вузол при старті отримує сертифікат, підписаний CA. Під час handshake клієнт надсилає отриманий сертифікат сервера до CA для верифікації підпису.

### Топологія гіперкуба

**n-вимірний гіперкуб** (Q_n) — граф, у якому 2^n вершин позначені n-бітовими двійковими числами. Дві вершини з'єднані ребром тоді і тільки тоді, коли їхні мітки відрізняються рівно в одному біті (відстань Гаммінга = 1).

**Властивості Q_n:**
| Властивість | Значення для Q_3 |
|---|---|
| Кількість вершин | 2^3 = 8 |
| Кількість ребер | 3 × 2^2 = 12 |
| Ступінь кожної вершини | 3 (регулярний граф) |
| Діаметр | 3 (макс. відстань між вершинами) |
| Зв'язність | 3-зв'язний (відмовостійкість) |
| Бісекційна ширина | 4 (мінімум ребер для розрізання навпіл) |

**XOR-маршрутизація (Greedy Routing):**
Для маршруту від вузла `A` до `B` обчислюється `XOR = A ⊕ B`. Кожен встановлений біт у XOR відповідає одному хопу. На кожному кроці інвертується молодший встановлений біт, що наближає поточний вузол до цілі. Алгоритм гарантує доставку за не більш ніж n = 3 хопи та є оптимальним (кожен хоп зменшує відстань Гаммінга на 1).

---

## Детальний опис файлів

### `src/types.ts` — Типи та інтерфейси

Центральний файл з усіма типами даних проєкту.

| Експорт | Тип | Опис |
|---------|-----|------|
| `TlsState` | enum | Стани TLS state machine: `IDLE`, `HELLO_SENT`, `HELLO_RECEIVED`, `CERT_VERIFYING`, `PREMASTER_SENT`, `PREMASTER_RECEIVED`, `ESTABLISHED` |
| `PacketType` | enum | Типи пакетів: `CLIENT_HELLO`, `SERVER_HELLO`, `CERT_VERIFY_REQ`, `CERT_VERIFY_RES`, `PREMASTER`, `FINISHED`, `APP_DATA`, `CHAT`, `FILE_TRANSFER` |
| `Certificate` | interface | Структура X.509 сертифіката: `subject`, `issuer`, `serial`, `validFrom`, `validTo`, `publicKey`, `signature` |
| `SessionKeys` | interface | Сесійні ключі: `aesKey` (Buffer), `hmacKey` (Buffer), `iv` (Buffer) |
| `Packet` | interface | Мережевий пакет: `id`, `src`, `dst`, `type`, `fragmentIndex`, `totalFragments`, `payload` |
| `EncryptedPayload` | interface | Зашифроване повідомлення: `ciphertext` (base64), `hmac` (base64) |
| `AppDataPayload` | interface | Прикладні дані: `appType` ("CHAT" \| "FILE"), `data` |
| `ChatPayload` | interface | Чат-повідомлення: `from`, `message` |
| `FilePayload` | interface | Файлова передача: `from`, `fileName`, `content` (base64) |
| `WorkerMessage` | interface | Базове повідомлення між потоками: `type`, `data` |
| `RoutePacketMessage` | interface | Команда маршрутизації пакета |
| `SendPacketMessage` | interface | Команда відправки пакета від вузла |
| `CertSignRequest` | interface | Запит на підпис сертифіката CA |
| `CertSignResponse` | interface | Відповідь CA з підписаним сертифікатом |
| `CertVerifyRequest` | interface | Запит на перевірку сертифіката |
| `CertVerifyResponse` | interface | Результат перевірки сертифіката |
| `NodeInitMessage` | interface | Ініціалізація вузла: `nodeId`, `certificate`, `privateKey` |
| `StartHandshakeMessage` | interface | Команда початку handshake з вузлом |
| `ChatMessage` | interface | Команда надсилання чат-повідомлення |
| `FileTransferMessage` | interface | Команда надсилання файлу |
| `StatusMessage` | interface | Запит статусу вузла |
| `StatusResponse` | interface | Відповідь зі списком сесій вузла |

### `src/utils/config.ts` — Конфігурація

Константи проєкту.

| Експорт | Значення | Опис |
|---------|----------|------|
| `PACKET_MAX_PAYLOAD` | 256 | Максимальний розмір payload одного пакета (байт) |
| `RSA_KEY_BITS` | 2048 | Довжина RSA ключа (біт) |
| `AES_KEY_SIZE` | 32 | Розмір AES ключа (байт) — 256 біт |
| `HMAC_KEY_SIZE` | 32 | Розмір HMAC ключа (байт) |
| `IV_SIZE` | 16 | Розмір вектора ініціалізації (байт) — 128 біт |
| `PREMASTER_SIZE` | 48 | Розмір premaster secret (байт) |
| `CLIENT_RANDOM_SIZE` | 32 | Розмір clientRandom (байт) |
| `SERVER_RANDOM_SIZE` | 32 | Розмір serverRandom (байт) |
| `NUM_NODES` | 8 | Кількість вузлів у гіперкубі (2^3) |
| `HYPERCUBE_DIMENSIONS` | 3 | Вимірність гіперкуба |
| `DEMO_DELAY_MS` | 500 | Затримка між кроками демо (мс) |

### `src/utils/logger.ts` — Логування

Утиліти для форматованого виведення логів з міткою часу.

| Експорт | Тип | Опис |
|---------|-----|------|
| `log(prefix, message)` | function | Базове логування: `[HH:MM:SS.mmm] [prefix] message` |
| `nodeLog(nodeId, message)` | function | Лог від імені вузла: `[Node X] message` |
| `caLog(message)` | function | Лог від CA: `[CA] message` |
| `routerLog(message)` | function | Лог від маршрутизатора: `[Router] message` |
| `systemLog(message)` | function | Системний лог: `[System] message` |

### `src/crypto/keys.ts` — Криптографічні операції

Обгортки над Node.js `crypto` для всіх криптографічних операцій.

| Експорт | Тип | Опис |
|---------|-----|------|
| `KeyPair` | interface | Пара ключів: `publicKey` (PEM), `privateKey` (PEM) |
| `generateRSAKeyPair()` | function | Генерація RSA-2048 пари ключів (SPKI/PKCS8, PEM) |
| `rsaEncrypt(data, publicKeyPem)` | function | RSA-OAEP шифрування даних публічним ключем |
| `rsaDecrypt(data, privateKeyPem)` | function | RSA-OAEP дешифрування приватним ключем |
| `rsaSign(data, privateKeyPem)` | function | RSA-SHA256 підпис → base64 |
| `rsaVerify(data, signature, publicKeyPem)` | function | Перевірка RSA-SHA256 підпису |
| `aesEncrypt(plaintext, key, iv)` | function | AES-256-CBC шифрування |
| `aesDecrypt(ciphertext, key, iv)` | function | AES-256-CBC дешифрування |
| `hmacSign(data, key)` | function | HMAC-SHA256 обчислення → base64 |
| `hmacVerify(data, signature, key)` | function | Перевірка HMAC-SHA256 (timing-safe) |
| `deriveSessionKeys(clientRandom, serverRandom, premasterSecret)` | function | HKDF-SHA256 виведення сесійних ключів: AES key + HMAC key + IV |
| `generateRandom(size)` | function | Генерація криптографічно стійких випадкових байтів |

### `src/crypto/certificate.ts` — Сертифікати X.509

Створення, підпис та перевірка спрощених X.509 сертифікатів.

| Експорт | Тип | Опис |
|---------|-----|------|
| `createCertificateData(subject, publicKey, issuer)` | function | Створення структури сертифіката з полями subject, publicKey, issuer, serial (UUID), термін дії 1 рік |
| `signCertificate(cert, caPrivateKey)` | function | Підпис сертифіката приватним ключем CA (RSA-SHA256) — додає поле `signature` |
| `verifyCertificate(cert, caPublicKey)` | function | Перевірка підпису сертифіката публічним ключем CA → `true`/`false` |

### `src/network/hypercube.ts` — Топологія гіперкуба

Функції для роботи з 3D гіперкубом: визначення сусідів та маршрутизація.

| Експорт | Тип | Опис |
|---------|-----|------|
| `getNeighbors(nodeId)` | function | Повертає масив сусідів вузла (вузли, що відрізняються на 1 біт) |
| `getNextHop(current, destination)` | function | Обчислює наступний хоп XOR-маршрутизацією (інверсія молодшого біта різниці) |
| `getRoute(src, dst)` | function | Повний маршрут від src до dst як масив вузлів |
| `nodeBinary(nodeId)` | function | Двійкове представлення вузла з ведучими нулями (наприклад, 3 → "011") |
| `getTopologyString()` | function | Текстове представлення всіх вузлів та їхніх сусідів |

### `src/network/packet.ts` — Фрагментація пакетів

Розбиття повідомлень на пакети розміром до 256 байт та збірка на приймальній стороні.

| Експорт | Тип | Опис |
|---------|-----|------|
| `fragmentMessage(src, dst, type, data)` | function | Фрагментація повідомлення: якщо `data` > 256 байт — розбиває на частини з єдиним UUID; кожен фрагмент містить `fragmentIndex` та `totalFragments` |
| `PacketReassembler` | class | Збірка фрагментів: метод `addFragment(packet)` → повертає `null` поки не зібрані всі фрагменти, або зібране повідомлення (string) коли всі фрагменти отримані |

### `src/network/router.ts` — Маршрутизатор гіперкуба

Центральний маршрутизатор, що пересилає пакети між worker threads по ребрах гіперкуба.

| Експорт | Тип | Опис |
|---------|-----|------|
| `HypercubeRouter` | class | Маршрутизатор: `registerWorker(nodeId, worker)` — реєстрація воркера, `routePacket(packet, fromNode)` — пересилка пакета до наступного хопу через `postMessage` |

### `src/tls/handshake.ts` — TLS State Machine

Менеджер TLS handshake — реалізує повний потік рукостискання.

| Експорт | Тип | Опис |
|---------|-----|------|
| `HandshakeContext` | interface | Контекст сесії: `peerNodeId`, `state` (TlsState), `isClient`, `clientRandom`, `serverRandom`, `premasterSecret`, `peerCertificate`, `sessionKeys`, `secureChannel` |
| `TlsHandshakeManager` | class | State machine з методами: `initiateHandshake(targetNode)` — ініціація як клієнт; `handleClientHello()` — обробка на стороні сервера; `handleServerHello()` — обробка на стороні клієнта; `handleCertVerifyResult()` — результат перевірки сертифіката; `handlePremaster()` — дешифрування premaster та derivation ключів; `handleFinished()` — верифікація Finished та встановлення сесії; `isEstablished()` — перевірка стану; `getSecureChannel()` — отримання SecureChannel; `getSessionsList()` — список активних сесій |

### `src/tls/session.ts` — Захищений канал

Симетричне шифрування/дешифрування після встановлення TLS сесії.

| Експорт | Тип | Опис |
|---------|-----|------|
| `SecureChannel` | class | Захищений канал: `encrypt(plaintext: Buffer)` → `EncryptedPayload` (AES-256-CBC + HMAC-SHA256); `decrypt(payload: EncryptedPayload)` → Buffer (перевірка HMAC, потім AES дешифрування) |

### `src/ca/ca-service.ts` — Certificate Authority

Логіка центру сертифікації.

| Експорт | Тип | Опис |
|---------|-----|------|
| `CertificateAuthority` | class | CA з методами: `publicKey` (getter) — публічний ключ CA; `issueCertificate(nodeId, nodePublicKey)` — створення та підпис сертифіката для вузла; `verify(cert)` — перевірка підпису сертифіката |

### `src/ca/ca-worker.ts` — Worker потік CA

Entry point для CA worker thread. Обробляє повідомлення від main thread:
- `CERT_SIGN_REQ` → видає підписаний сертифікат (`CERT_SIGN_RES`)
- `CERT_VERIFY_REQ` → перевіряє підпис сертифіката (`CERT_VERIFY_RES`)
- `GET_CA_PUBLIC_KEY` → повертає публічний ключ CA

### `src/node/node-worker.ts` — Worker потік вузла

Entry point для worker thread кожного вузла мережі. Об'єднує всі компоненти:
- Ініціалізація `TlsHandshakeManager` з callbacks
- Прийом та пересилка пакетів (forwarding через гіперкуб)
- Збірка фрагментів через `PacketReassembler`
- Обробка `APP_DATA` — дешифрування та розбір чат/файл повідомлень
- Черга `pendingMessages` — буферизація повідомлень до встановлення TLS сесії
- Автоматичний handshake при першому повідомленні до нового вузла

### `src/app/chat.ts` — Чат-повідомлення

Кодування чат-повідомлень для передачі через захищений канал.

| Експорт | Тип | Опис |
|---------|-----|------|
| `encodeChatMessage(from, message, channel)` | function | Формує `AppDataPayload` з `appType: "CHAT"`, серіалізує в JSON, шифрує через `SecureChannel.encrypt()` → повертає JSON string з `ciphertext` та `hmac` |

### `src/app/file-transfer.ts` — Передача файлів

Кодування файлових передач для захищеного каналу.

| Експорт | Тип | Опис |
|---------|-----|------|
| `encodeFileTransfer(from, fileName, content, channel)` | function | Кодує вміст файлу в base64, формує `AppDataPayload` з `appType: "FILE"`, серіалізує та шифрує через `SecureChannel` |

### `src/index.ts` — Головний оркестратор

Точка входу програми. Запускає CA worker, 8 вузлів, виконує демонстрацію та запускає інтерактивний CLI.

Основні функції:
- `startCA()` — запуск CA worker thread, очікування `CA_READY`
- `requestCertFromCA()` — запит на підпис сертифіката
- `startNodes()` — створення 8 node workers, генерація RSA ключів, отримання сертифікатів, реєстрація в `HypercubeRouter`
- `runDemo()` — автоматична демонстрація: handshake (0→7), чат (0→7), файл (3→5)
- `startCLI()` — інтерактивна командна оболонка (`chat`, `file`, `status`, `quit`)
- `shutdown()` — коректне завершення всіх worker threads

---

## Практична реалізація

### Handshake — встановлення захищеного з'єднання

#### Крок 1: Генерація RSA ключів та отримання сертифіката

При старті кожен вузол генерує пару RSA-2048 ключів та отримує підписаний CA сертифікат:

```typescript
export function generateRSAKeyPair(): KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: RSA_KEY_BITS,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

const keyPair = generateRSAKeyPair();
const cert = await requestCertFromCA(ca, nodeId, keyPair.publicKey);
```

CA підписує сертифікат своїм приватним ключем:

```typescript
export function signCertificate(cert: Certificate, caPrivateKey: string): Certificate {
  const data = getCertDataForSigning(cert);
  const sig = rsaSign(data, caPrivateKey);
  return { ...cert, signature: sig };
}
```

#### Крок 2: ClientHello

Клієнт генерує 32-байтовий випадковий `clientRandom` та надсилає серверу:

```typescript
const clientRandom = generateRandom(CLIENT_RANDOM_SIZE);
const ctx: HandshakeContext = {
  peerNodeId: targetNode,
  state: TlsState.HELLO_SENT,
  isClient: true,
  clientRandom,
};
this.contexts.set(targetNode, ctx);

const payload = JSON.stringify({
  clientRandom: clientRandom.toString('base64'),
});
this.onSendPacket(targetNode, PacketType.CLIENT_HELLO, payload);
```

#### Крок 3: ServerHello + Сертифікат

Сервер генерує свій `serverRandom` та надсилає його разом зі своїм сертифікатом:

```typescript
const { clientRandom } = JSON.parse(data);
const serverRandom = generateRandom(SERVER_RANDOM_SIZE);

const ctx: HandshakeContext = {
  peerNodeId: fromNode,
  state: TlsState.HELLO_RECEIVED,
  isClient: false,
  clientRandom: Buffer.from(clientRandom, 'base64'),
  serverRandom,
};

const payload = JSON.stringify({
  serverRandom: serverRandom.toString('base64'),
  certificate: this.certificate,
});
this.onSendPacket(fromNode, PacketType.SERVER_HELLO, payload);
```

#### Крок 4: Перевірка сертифіката через CA

Клієнт надсилає отриманий сертифікат на перевірку до CA worker:

```typescript
function requestCertVerify(cert: Certificate, peerId: number): void {
  const req: CertVerifyRequest = {
    type: 'CERT_VERIFY_REQ',
    requestId: crypto.randomUUID(),
    certificate: cert,
    fromNode: nodeId,
  };
  parentPort!.postMessage(req);
}

verify(cert: Certificate): boolean {
  return verifyCertificate(cert, this.keyPair.publicKey);
}
```

#### Крок 5: Premaster Secret Exchange

Після успішної верифікації клієнт генерує 48-байтовий premaster secret, шифрує RSA-OAEP публічним ключем сервера:

```typescript
const premasterSecret = generateRandom(PREMASTER_SIZE);
ctx.premasterSecret = premasterSecret;

const encrypted = rsaEncrypt(premasterSecret, ctx.peerCertificate!.publicKey);

const payload = JSON.stringify({
  encryptedPremaster: encrypted.toString('base64'),
});
this.onSendPacket(peerId, PacketType.PREMASTER, payload);
```

#### Крок 6: Derivation сесійних ключів (HKDF)

Обидві сторони виводять однакові сесійні ключі з ключового матеріалу:

```typescript
export function deriveSessionKeys(
  clientRandom: Buffer,
  serverRandom: Buffer,
  premasterSecret: Buffer,
): SessionKeys {
  const seed = Buffer.concat([clientRandom, serverRandom, premasterSecret]);
  const keyMaterial = crypto.hkdfSync(
    'sha256', seed, Buffer.alloc(0), 'tls-session-keys',
    AES_KEY_SIZE + HMAC_KEY_SIZE + IV_SIZE
  );
  const buf = Buffer.from(keyMaterial);
  return {
    aesKey:  buf.subarray(0, AES_KEY_SIZE),
    hmacKey: buf.subarray(AES_KEY_SIZE, AES_KEY_SIZE + HMAC_KEY_SIZE),
    iv:      buf.subarray(AES_KEY_SIZE + HMAC_KEY_SIZE),
  };
}
```

#### Крок 7: Finished — підтвердження

Сервер першим надсилає зашифроване Finished повідомлення для підтвердження коректності ключів:

```typescript
const sessionKeys = deriveSessionKeys(ctx.clientRandom!, ctx.serverRandom!, premasterSecret);
ctx.secureChannel = new SecureChannel(sessionKeys);

const finishedData = ctx.secureChannel.encrypt(Buffer.from('server-finished'));
this.onSendPacket(fromNode, PacketType.FINISHED, JSON.stringify(finishedData));

const decrypted = ctx.secureChannel.decrypt(encrypted);
if (decrypted.toString() !== 'server-finished') {
  return;
}
const finishedData = ctx.secureChannel.encrypt(Buffer.from('client-finished'));
this.onSendPacket(fromNode, PacketType.FINISHED, JSON.stringify(finishedData));

ctx.state = TlsState.ESTABLISHED;
this.onEstablished(fromNode, ctx.secureChannel);
```

---

### Надсилання повідомлення (чат)

Після встановлення TLS сесії вузли обмінюються зашифрованими повідомленнями.

#### Крок 1: Шифрування AES-256-CBC + HMAC

```typescript
export function encodeChatMessage(from: number, message: string, channel: SecureChannel): string {
  const payload: AppDataPayload = {
    appType: 'CHAT',
    data: { from, message } as ChatPayload,
  };
  const encrypted = channel.encrypt(Buffer.from(JSON.stringify(payload)));
  return JSON.stringify(encrypted);
}

encrypt(plaintext: Buffer): EncryptedPayload {
  const ciphertext = aesEncrypt(plaintext, this.keys.aesKey, this.keys.iv);
  const hmac = hmacSign(ciphertext, this.keys.hmacKey);
  return {
    ciphertext: ciphertext.toString('base64'),
    hmac,
  };
}
```

#### Крок 2: Фрагментація та відправка

```typescript
function sendPackets(dst: number, type: PacketType, data: string): void {
  const packets = fragmentMessage(nodeId, dst, type, data);
  for (const packet of packets) {
    parentPort!.postMessage({ type: 'SEND_PACKET', packet });
  }
}
```

#### Крок 3: Маршрутизація по гіперкубу

```typescript
routePacket(packet: Packet, fromNode: number): void {
  if (fromNode === packet.dst) {
    this.deliverToWorker(packet.dst, packet);
    return;
  }
  const nextHop = getNextHop(fromNode, packet.dst);
  this.deliverToWorker(nextHop, packet);
}

export function getNextHop(current: number, destination: number): number {
  const diff = current ^ destination;
  const lowestBit = diff & (-diff);
  return current ^ lowestBit;
}
```

#### Крок 4: Збірка фрагментів та дешифрування

```typescript
const message = reassembler.addFragment(packet);
if (!message) return;

function handleAppData(fromNode: number, data: string): void {
  const channel = handshakeManager.getSecureChannel(fromNode);
  const encrypted = JSON.parse(data);
  const decrypted = channel.decrypt(encrypted);
  const appData = JSON.parse(decrypted.toString());

  if (appData.appType === 'CHAT') {
    const chat = appData.data;
    nodeLog(nodeId, `Received chat from Node ${chat.from}: "${chat.message}"`);
  }
}

decrypt(payload: EncryptedPayload): Buffer {
  const ciphertextBuf = Buffer.from(payload.ciphertext, 'base64');
  if (!hmacVerify(ciphertextBuf, payload.hmac, this.keys.hmacKey)) {
    throw new Error('HMAC verification failed — message tampered');
  }
  return aesDecrypt(ciphertextBuf, this.keys.aesKey, this.keys.iv);
}
```

---

### Надсилання файлу

Передача файлів працює аналогічно до чату, але з додатковим кроком кодування вмісту в base64.

#### Крок 1: Кодування base64 та шифрування

```typescript
export function encodeFileTransfer(
  from: number, fileName: string, content: string, channel: SecureChannel
): string {
  const payload: AppDataPayload = {
    appType: 'FILE',
    data: {
      from,
      fileName,
      content: Buffer.from(content).toString('base64'),
    } as FilePayload,
  };
  const encrypted = channel.encrypt(Buffer.from(JSON.stringify(payload)));
  return JSON.stringify(encrypted);
}
```

#### Крок 2: Фрагментація та маршрутизація

Файловий payload зазвичай більший за 256 байт, тому фрагментується на кілька пакетів:

```typescript
export function fragmentMessage(src: number, dst: number, type: PacketType, data: string): Packet[] {
  const buf = Buffer.from(data, 'utf-8');
  const id = crypto.randomUUID();

  if (buf.length <= PACKET_MAX_PAYLOAD) {
    return [{ id, src, dst, type, fragmentIndex: 0, totalFragments: 1, payload: buf.toString('base64') }];
  }

  const totalFragments = Math.ceil(buf.length / PACKET_MAX_PAYLOAD);
  const packets: Packet[] = [];
  for (let i = 0; i < totalFragments; i++) {
    const start = i * PACKET_MAX_PAYLOAD;
    const end = Math.min(start + PACKET_MAX_PAYLOAD, buf.length);
    packets.push({
      id, src, dst, type,
      fragmentIndex: i,
      totalFragments,
      payload: buf.subarray(start, end).toString('base64'),
    });
  }
  return packets;
}
```

#### Крок 3: Збірка, дешифрування та декодування

```typescript
addFragment(packet: Packet): string | null {
  this.fragments.get(packet.id)!.set(packet.fragmentIndex, packet);

  if (this.fragments.get(packet.id)!.size === packet.totalFragments) {
    const buffers: Buffer[] = [];
    for (let i = 0; i < packet.totalFragments; i++) {
      buffers.push(Buffer.from(frags.get(i)!.payload, 'base64'));
    }
    return Buffer.concat(buffers).toString('utf-8');
  }
  return null;
}

if (appData.appType === 'FILE') {
  const file = appData.data;
  const contentSize = Buffer.from(file.content, 'base64').length;
  nodeLog(nodeId, `Received file "${file.fileName}" from Node ${file.from} (${contentSize} bytes)`);
}
```

---

## Структура файлів

```
src/
  types.ts                  — Всі інтерфейси (Packet, Certificate, SessionKeys, тощо)
  utils/config.ts           — Константи: PACKET_MAX_PAYLOAD=256, RSA_KEY_BITS=2048, тощо
  utils/logger.ts           — Логування з префіксами [Node X] / [CA] / [Router]
  crypto/keys.ts            — RSA encrypt/decrypt/sign/verify, AES-256-CBC, HMAC, HKDF
  crypto/certificate.ts     — Спрощений X.509: створення, підпис, перевірка сертифікатів
  network/hypercube.ts      — getNeighbors(), getNextHop(), getRoute() — XOR маршрутизація
  network/packet.ts         — fragmentMessage(), PacketReassembler (ліміт 256 байт)
  network/router.ts         — HypercubeRouter — пересилка пакетів по ребрах гіперкуба
  tls/handshake.ts          — TLS state machine: IDLE→HELLO_SENT→CERT_VERIFYING→...→ESTABLISHED
  tls/session.ts            — SecureChannel: AES-256-CBC шифрування + HMAC верифікація
  ca/ca-service.ts          — CertificateAuthority: видача та перевірка сертифікатів
  ca/ca-worker.ts           — CA worker entry point
  node/node-worker.ts       — Node worker: TLS handshake + маршрутизація + прикладні дані
  app/chat.ts               — Кодування/декодування чат-повідомлень через SecureChannel
  app/file-transfer.ts      — Кодування/декодування файлових передач
  index.ts                  — Головний оркестратор: запуск воркерів, демо, CLI
```

## Використані криптографічні алгоритми

| Алгоритм | Де використовується |
|----------|---------------------|
| **RSA-2048** (OAEP) | Шифрування premaster secret |
| **RSA-2048** (SHA256) | Підпис/перевірка сертифікатів CA |
| **AES-256-CBC** | Симетричне шифрування даних після handshake |
| **HMAC-SHA256** | Перевірка цілісності зашифрованих повідомлень |
| **HKDF** (SHA256) | Derivation сесійних ключів з key material |

## Запуск

```bash
npm install
npm run demo
```

`npm run demo` компілює TypeScript та запускає автоматичну демонстрацію:
1. Запуск CA та 8 вузлів
2. TLS handshake між Node 0 та Node 7 (3 хопи)
3. Зашифрований чат Node 0 → Node 7
4. Зашифрована передача файлу Node 3 → Node 5
5. Інтерактивний CLI

### Команди CLI

```
chat <src> <dst> <message>   — відправити зашифроване повідомлення
file <src> <dst> <text>      — відправити зашифрований файл
status                       — показати стан TLS сесій всіх вузлів
quit                         — завершити роботу
```

---

## Список літератури

1. **RFC 5246** — The Transport Layer Security (TLS) Protocol Version 1.2. T. Dierks, E. Rescorla. IETF, 2008. https://datatracker.ietf.org/doc/html/rfc5246
2. **RFC 8446** — The Transport Layer Security (TLS) Protocol Version 1.3. E. Rescorla. IETF, 2018. https://datatracker.ietf.org/doc/html/rfc8446
3. **RFC 5280** — Internet X.509 Public Key Infrastructure Certificate and CRL Profile. D. Cooper et al. IETF, 2008. https://datatracker.ietf.org/doc/html/rfc5280
4. **RFC 5869** — HMAC-based Extract-and-Expand Key Derivation Function (HKDF). H. Krawczyk, P. Eronen. IETF, 2010. https://datatracker.ietf.org/doc/html/rfc5869
5. **RFC 8017** — PKCS #1: RSA Cryptography Specifications Version 2.2. K. Moriarty et al. IETF, 2016. https://datatracker.ietf.org/doc/html/rfc8017
6. **FIPS 197** — Advanced Encryption Standard (AES). NIST, 2001. https://csrc.nist.gov/publications/detail/fips/197/final
7. **RFC 2104** — HMAC: Keyed-Hashing for Message Authentication. H. Krawczyk et al. IETF, 1997. https://datatracker.ietf.org/doc/html/rfc2104
8. **Node.js Crypto Documentation** — https://nodejs.org/api/crypto.html
9. **Node.js Worker Threads Documentation** — https://nodejs.org/api/worker_threads.html
10. Leighton F.T. — *Introduction to Parallel Algorithms and Architectures: Arrays, Trees, Hypercubes.* Morgan Kaufmann, 1992.
11. Saad Y., Schultz M.H. — *Topological Properties of Hypercubes.* IEEE Transactions on Computers, 37(7), 1988.

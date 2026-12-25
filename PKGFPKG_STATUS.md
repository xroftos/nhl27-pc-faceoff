# Статус: поддержка FPKG / FFPFSC в nhl27-pc-faceoff

## Цель
Запуск игр, упакованных в **FPKG** (`.pkg` / `.fpkg`), напрямую из пака через
архивный слой эмулятора (`Formats[]`, виртуальные пути `arch!/`) — без
предварительной распаковки. FFPFSC (`.ffpfsc` / `.ffpfs`) — следующий этап.

## Архитектура цепочки FPKG

```
.pkg файл
  └─ FIH/CNT заголовок .................... pkgFpkg.{h,cpp}   (pfs_offset/pfs_size,
                          хинт супер-блока, content id → EKPFS через SHA3-лестницу)
  └─ внешний PFS-конверт (S32) ........... pkgOuterPfs.{h,cpp} (XTS per-block,
                          суперблок plaintext, block-sig деревья, uroot = инод 2)
      └─ uroot/{pfs_image.dat, naps_pkg_layout.dat}
          └─ NAPS-план блоков ............. pkgNaps.{h,cpp}   (4 диалекта обхода,
                          Kraken-флаги, дедуп/дыры; MountSource без материализации)
              └─ внутренний PFSv2 ......... pkgPfsReader.{h,cpp} (иноды 0xA8, 390/блок,
                          режимы 0x4xxx=dir / 0x8xxx=file, кэш листингов)
                  └─ /uroot/app0 → корень архива (pkgFpkgReader.{h,cpp})
```

Бэкенд `ArchiveReader` собирает цепочку целиком в `OpenFpkgArchive`; корень
архива маппится на `/uroot/app0` внутреннего образа (с фолбэками на `/uroot` и
корень), поэтому `eboot.bin` и `sce_sys/` видны как члены архива — так же, как
`.zar` с распакованным app0.

## Что сделано

### 1. `pkgCrypto.{h,cpp}` — криптографический фундамент (коммит `43c58f7`)
SHA-256 (FIPS 180-4), SHA3-256/Keccak (FIPS 202), HMAC-SHA256 (RFC 2104/4231),
AES-128 ECB/CBC/XTS (FIPS 197 / IEEE 1619). Без внешних библиотек.
KAT-тесты (`tests/pkgCryptoTests.cpp`) зарегистрированы в CMake как
`pkg_crypto_tests`, все проходят (проверено и напрямую g++).

### 2. `pkgKraken.{h,cpp}` — декодер Oodle Kraken / newLZ (коммит `ba3f04e`)
Порт MIT-референса (pearlxcore/ProsperoPkgTool, clean-room): entropy-потоки,
Huffman (Old/New кодовые длины, 3-потоковое ядро), Golomb-Rice, LZ-прогоны
(raw/sub/delta), excess framing, scaled distances.

### 3. `pkgFpkg.{h,cpp}` — заголовок FPKG
- Магик `\x7FFIH` (ровно 4 байта; @0x05 — signed-байт варианта), версия 3.
- Компоновка finalized-образа: FIH-регион 0x10000 → PFS-образ → CNT-контейнер.
  CNT ищется по указателю `FIH@0x58` (абсолютное смещение; validated по магику,
  форме полей и форме content-id «XXXXXXX-XXXXXXXXX_XX-…»), с фолбэк-сканом
  FIH-региона на первые 0x10000 байтов. (Первый вариант искал CNT в первых
  0x80 байтах файла — там он физически не помещается; исправлено по
  ProsperoFihBuilder.)
- `entry_table_offset` — **u32** @0x18 CNT (восстановленная после сессии-2
  читала u64 — баг); `pfs_size` u64 @0x18 FIH; хинт супер-блока u64 @0x20 FIH
  (абсолютное смещение, как пишет билдер: `0x10000 + image-relative`) с
  валидацией выравнивания (0 = скан от эмулятора).
- `EKPFS = ComputeKeys(cid, '0'*32, idx=1)` — SHA3-лестница. Сплит
  data/tweak-ключей делается на стороне XTS-лестницы, EKPFS сам не сплитится.

### 4. `pkgOuterPfs.{h,cpp}` — внешний PFS-конверт (S32)
- Суперблок: plaintext, проба `u64@0 == 2` + `u64@8 == 20130315` (LE i64);
  хинт FIH или обратный скан (data-first держит его ближе к концу образа).
  Проба читает полный 64 КиБ блок (первый вариант писал его в 16-байтовый
  буфер — смахивание стека на каждом открытии; поймано smoke-тестом под ASan).
- Ключевая лестница: `inner = HMAC(EKPFS, seed16)`,
  `encKey = HMAC(inner, LE32(1)‖seed16)`, tweak=encKey[0:16], data=encKey[16:32]
  → `PkgCrypto::AesXts(data, tweak)`. Seed `PPRPLAIN-NOAUTH!` — plain-ветка.
- Классификация секторов: блоки `pfs_image.dat` → sector=индекс; прочие →
  `0x800000000000|индекс`; супер-блок — plaintext.
- S32-иноды 0x2C8: mode@0, flags@4, size@8, sizeCompressed@0x10, blocks u32@0x60,
  12×BlockSig32 @0x64 (stride 36, блок на +32), 5×косвенных корней @0x214.
  uroot = инод 2. Инод-сиг супер-блока — S64 @0x50: ib-записи на **+0x248**
  (латентный баг MIT-ридера на 0x244 не перенесён), db[0].block = 0xD8 абс.
- `dinodeStart = superIdx+1+indirectCount` (счёт ненулевых ib-корней) с
  фолбэком на db[0]. Косвенные деревья: глубина 1–5, 1820 записей/блок,
  лист = индекс данных; обход ограничен `inode.Blocks`.
- Разбор uroot-дирентов, ResolveBlocks по списку блоков (не эвристика
  `(superIdx−1)·64K`), чтение файлов по блокам с кэшем одного блока.

### 5. `pkgNaps.{h,cpp}` — NAPS-план внутреннего образа
- Разбор: заголовок 16Б (два битовых u64-слова), секции digest/shuffle/fidx
  (6Б: 40-бит LE офсет + type, завершающий type=0x40 = конец маунта), u2c
  (10Б: u24-база + 7 дельт), CblockInfo 9Б на align8-базе. STD/RUN 72-битные
  записи.
- Обход: `unc = ((next.uoff−curr.uoff−1)&0x3FFFF)+1`,
  `comp = (EndCoff−curr.coff)&0x3FFFF` (EndCoff = coff следующего STD или
  CoffsetEndMod256K следующего RUN), evenComp = ClenEvenMinus1+1.
- Классификация: zero-hole (легаси-форма even==0/odd==0/kde==0 и нативная
  8/16Б-форма), stored (маркер raw[8]&0x08 + shape-детект завёрнутого
  полного 256K-спана), dedup (comp==0, алиасы по source-курсору), kraken
  (comp<unc). Курсор: RUN-ребаза `(coffStart256K<<18)|coff`; продвижение —
  всем, кроме легаси-дыр и dedup.
- 4 диалекта с валидацией и нормализованным сравнением карт:
  compatible-coffset-v1 → native-span-v1 → indexed-coffset-v1 (восстановление
  целых sparse-страниц по u2c-анкорам) → last-resort sparse-fidx.
  При неоднозначности — проба `/uroot` с бюджетом 32 МиБ декодирования.
- `DeriveKrakenFlags`: even&4→0x02, even&2→0x01, odd&4→0x20, odd&2→0x10.
- `NapsMountSource`: бинпоиск блока, кэш 1 блок, алиасы глубиной ≤32,
  хвост маунта до align64K читается нулями.

### 6. `pkgPfsReader.{h,cpp}` — внутренний PFSv2
- Над абстрактным `MountSource` (без материализации образа).
- Суперблок: скан 64K-границ (проба i64@0==2, i64@8==20130315, u32@0x20==0x10000),
  вперёд/назад попеременно; таблица инодов с sb+0x10000, иноды 0xA8, 390/блок.
- **Режимы-семейства** (исправление formats.md §4, св. ProsperoInnerImageAssembler):
  0x416D/0x4168 = каталоги, 0x816D/0x8168 = файлы — тип даёт старшая тетрада
  mode (`& 0xF000`). dirent: 4×u32 + name@0x10, recLen==0 — конец блока.
- Find/List/Read, id = индекс инода; кэш листингов; валидация корня при открытии;
  ремонт truncated-offsets директорий (генераторы, обрезавшие 64-битные
  dataOffset до 32 бит за 4 GiB).

### 7. `pkgFpkgReader.{h,cpp}` — сборка цепочки
`OpenFpkgArchive`: ParseFpkgHeader → OuterPfs::Open → чтение naps (целиком,
с кэпом 4 МиБ) → SelectBlockPlan (с пробой /uroot) → NapsMountSource →
InnerPfsReader → выбор базы корня (`uroot/app0` → `uroot` → `""`, приоритет —
где лежит eboot.bin) → `ArchiveReader`. Лямбда чтения pfs_image.dat держит
сырой указатель на OuterPfs (объект живёт в ридере; порядок уничтожения
проверен). Ошибки — в stdout.

### 8. Интеграция
- `archive.h`: `ArchiveReader` вынесен в публичный заголовок (нужен бэкендам
  в других TU); `archive.cpp`: `Formats[] = {.zar, .pkg, .fpkg}`.
  `.ffpfs`/`.ffpfsc` пока **не** зарегистрированы (нужен exFAT-слой).
- `--game x.pkg` работает через общий путь `IsSupportedArchive` →
  `MakeArchivePath` (main.cpp менять не пришлось).
- Лаунчер: `add_archive` принимает `.pkg`/`.fpkg`, фильтры диалогов выбора
  (`*.pkg;*.fpkg`), `IsArchivePath`, подпись в статус-баре.

### 9. Тесты
- `tests/pkgCryptoTests.cpp` + цель `pkg_crypto_tests` — KAT-векторы
  SHA-256/SHA3-256/HMAC/AES ECB-CBC-XTS; все проходят (g++, -O2).
- `tests/pkgFpkgSmokeTests.cpp` + цель `pkg_fpkg_smoke_tests` —
  **end-to-end smoke-тест**: собирает синтетический, но побайтово
  реалистичный FPKG (FIH-регион 0x10000 с CNT после образа, внешний PFS с
  plaintext-суперблоком, NAPS с RUN-ребазой и sentinel-fidx, внутренний
  PFSv2 в data-first компоновке), пишет во временный файл и открывает через
  реальную цепочку `OpenFpkgArchive`. Две сцены: XTS-шифрованный образ
  (настоящая лестница ключей и классификация секторов) и community-образ
  без шифрования (plain-ветка `PPRPLAIN-NOAUTH!`). EKPFS/XTS-лестница
  вычисляются в тесте независимо от прод-кода. Проверяет Find/List/Read,
  вложенные каталоги, оконные чтения, отрицательные пробы — для обеих сцен.
  Пройден под g++ -O2 и под ASan+UBSan (0 ошибок). Именно он поймал два
  реальных бага: поиск CNT в первых 0x80 байтах и 16-байтовый буфер пробы
  супер-блока (смахивание стека).
  Для CMake-сборки тест линкует `common` и определяет
  `KYTY_PKGFPKG_SMOKE_LINKS_COMMON`; автономный g++-прогон использует
  stand-in `Common::File`.

## Проверки сборки в этой среде
- Нет cmake и сабмодуля zarchive: все новые/изменённые TU прогнаны
  `g++ -std=c++20 -fsyntax-only -Wall -Wextra` (0 предупреждений;
  единственное предупреждение в archive.cpp — предсуществующий
  `-Wmissing-field-initializers` в ParsePath из HEAD). KAT- и smoke-тесты
  скомпилированы и пройдены напрямую g++ (smoke — дополнительно под
  ASan+UBSan).

## Что осталось

| Этап | Что нужно | Статус |
|------|-----------|--------|
| 1 | pkgKraken-порт | ✅ `ba3f04e` |
| 2 | Автотест Kraken (фикстуры из реального образа) | ⬜ нужен реальный образ |
| 3 | Внешний S32 + внутренний PFSv2 + NAPS | ✅ написано + ✅ end-to-end smoke-тест (синтетический FPKG, ASan-clean); ⬜ валидация на реальном FPKG |
| 4 | FFPFSC: PFSC (готов: `pkgPfsc`) + exFAT-слой | ⬜ exFAT-ридер + бэкенд |
| 5 | CNT-записи пака (sce_sys вне PFS → члены архива) | ⬜ (сейчас param.json вне PFS недоступен — эмулятор стартует с дефолтами) |
| 6 | Полная сборка (нужен cmake + zarchive) и прогон на NHL 27 | ⬜ машина пользователя |

### Известные риски / заметки
- Точность всех смещений сверена с MIT-источниками (outerpfs.cs, innerpfs.cs,
  ps5inner.cs, ProsperoNapsLayout.cs, ProsperoInnerImageAssembler.cs,
  ProsperoFihBuilder.cs, ProsperoCntBuilder.cs) и
  `docs/faceoff-pkg/formats.md`; латентные баги MIT-ридера (ib@0x248, i64@+32)
  исправлены. Smoke-тест покрывает компоновку finalized-образа, XTS-лестницу,
  классификацию секторов, S32-деревья, NAPS-диалект compatible-coffset-v1,
  внутренний PFSv2 и plain-ветку `PPRPLAIN-NOAUTH!`. Не покрыто тестом:
  Kraken-сжатые блоки, sparse-диалекты (indexed/sparse-fidx), образы > 4 ГиБ —
  их закроет валидация на реальном образе NHL 27.
- Хинт супер-блока FIH @0x20 может отсутствовать — есть обратный скан.
- `pfs_image.dat` в реальных FPKG всегда Kraken-сжат по NAPS-плану; читатель
  не предполагает сырой PFS (восстановление сессии-2 убрано).
- Диалекты NAPS валидируются sentinel-fidx + пробой /uroot (бюджет 32 МиБ).

### Лицензии
- Всё новое — GPL-2.0 (форк); форматные знания — из faceoff-pkg RE.
- MIT-референсы (pearlxcore/ProsperoPkgTool) — clean-room порт идей, код
  GPL-источников не копировался. `docs/faceoff-pkg/license.md` — детали.

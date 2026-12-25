# Статус: поддержка FPKG / FFPFSC в nhl27-pc-faceoff

## Цель
Запуск игр, упакованных в **FPKG** (`.pkg` / `.fpkg`) и **FFPFSC**
(`.ffpfsc` / `.ffpfs`), напрямую из пака через архивный слой эмулятора
(`Formats[]`, виртуальные пути `arch!/`) — без предварительной распаковки.
Обе цепочки написаны, покрыты end-to-end smoke-тестами и **собраны релизом
GitHub Actions** (Windows clang-cl и Linux clang, все тесты зелёные на обеих
платформах); осталась валидация на реальных образах. Готовый релиз:
https://github.com/xroftos/nhl27-pc-faceoff/releases/tag/KytyPS5-2026-12-25-1e1c5f6

## Архитектура цепочки FFPFSC

```
.ffpfsc файл (тот же конверт FIH/CNT, что и FPKG)
  └─ FIH/CNT заголовок .................... pkgFpkg.{h,cpp}   (общий с FPKG)
  └─ внешний PFS-конверт (S32) ........... pkgOuterPfs.{h,cpp} (общий с FPKG)
      └─ uroot держит один PFSC-файл ("<titleId>.exfat" у mkpfs;
          находится по магику "PFSC", имя не важно)
          └─ PFSC-поток .................. pkgPfsc.{h,cpp}   (таблица офсетов,
                          блоки raw/zlib, кэш 1 блока, PfscMountSource)
              └─ exFAT-образ ............. pkgExfat.{h,cpp}  (boot sector, FAT,
                          NoFatChain, диренты 0x83/0x81/0x82/0x85/0xC0/0xC1,
                          UTF-16 имена)
                  └─ /app0 (или корень exFAT) → корень архива
                                            (pkgFfpfscReader.{h,cpp})
```

Лейаут PFSC-заголовка (0x30 байт): сцено-стандарт — версия u32@0x08,
blocksize u32@0x0C + u64@0x10, tablePos u64@0x18 (обычно 0x400),
dataStart u64@0x20 (у mkpfs всегда 0x10000), logical size u64@0x28;
`(blockCount+1)` u64-офсетов, дальше данные. Блок длиной == blocksize —
сырой, короче — один zlib-поток (2-байтовая «шапка» из formats.md §5 — это
CMF/FLG самого zlib-потока). blockCount берётся из `logical/blockSize`
(у mkpfs таблица добита нулями до 0x10000, размер таблицы ≠ числу блоков);
при отсутствии поля размера — из монотонного префикса таблицы. Конфликт
лейаутов (formats.md §5 даёт все поля со сдвигом +4) разрешён
авто-детектом с жёсткой валидацией (`TrySceneLayout` → `TryShiftedLayout`):
сцено-лейаут первичен — его пишут оба рабочих конвертера
(PS4pkg_to_ffpfsc и PS5-FFPFSC-PRO, у обоих внутри mkpfs), файлы монтируются
на реальных PS5.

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
  в других TU); `archive.cpp`: `Formats[]` — `.zar`, `.pkg`/`.fpkg` (FPKG),
  `.ffpfsc`/`.ffpfs` (FFPFSC). Конверт FIH/CNT общий, поэтому пары
  расширений открываются через кросс-фолбэк: сначала родная цепочка, затем
  вторая (`OpenFpkgEnvelope` / `OpenFfpfscEnvelope`).
- `--game x.pkg` / `x.ffpfsc` работает через общий путь `IsSupportedArchive`
  → `MakeArchivePath` (main.cpp менять не пришлось).
- Лаунчер: `add_archive` принимает `.pkg`/`.fpkg`/`.ffpfsc`/`.ffpfs`, фильтры
  диалогов выбора (`*.pkg;*.fpkg;*.ffpfsc;*.ffpfs`), `IsArchivePath`, подпись
  в статус-баре.
- Сборка: zlib (нужен PFSC-блокам этапа 2) добавлен в `3rdparty/CMakeLists.txt`
  — v1.3.1 через FetchContent populate-only (свой CMakeLists zlib хардкодит
  SHARED и примеры), статическая цель `kyty_zlib` с алиасом `ZLIB::ZLIB` по
  образцу zarchive; линкуется в `common` (PRIVATE) и напрямую в
  `pkg_ffpfsc_smoke_tests` (тест жмёт свои блоки сам).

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
- `tests/pkgFfpfscSmokeTests.cpp` + цель `pkg_ffpfsc_smoke_tests` —
  end-to-end smoke-тест цепочки FFPFSC: тот же конверт FIH/CNT, внешний PFS
  (XTS-шифрованный или plain `PPRPLAIN-NOAUTH!`), PFSC-обёртка синтетического
  exFAT-тома (boot-сектор, FAT-цепочки, bitmap/upcase/label-диренты,
  app0/eboot.bin + sce_sys/param.json). Пять сцен: encrypted + сцено-лейаут
  PFSC; plain + непадденный последний блок (zero-fill хвоста на кэше); plain +
  NoFatChain + packed-таблица + дерево в корне exFAT (корень архива — "");
  plain + сдвинутый лейаут заголовка (formats.md §5, blockCount из
  монотонного префикса таблицы); негативная — uroot без PFSC-файла. EKPFS- и
  XTS-лестницы и zlib-потоки тест строит независимо от прод-кода. Пройден
  под g++ -O2 и ASan+UBSan (0 ошибок).

### 10. Цепочка FFPFSC (этап 2)
- `pkgPfsc.{h,cpp}` — переписан: авто-детект двух лейаутов 0x30-заголовка
  PFSC. Сцено-лейаут (на нём оба рабочих конвертера сцены, оба внутри mkpfs):
  версия u32@0x08 = 6, blockSize u32@0x0C + u64@0x10, tablePos u64@0x18
  (обычно 0x400), dataStart u64@0x20 (у mkpfs 0x10000), logicalSize u64@0x28 —
  первичен, с перекрёстной проверкой logicalSize/blockSize == blockCount.
  Сдвинутый (+4 у пяти полей, formats.md §5, без поля размера) — фолбэк по
  структурным проверкам. `DecodeBlock`: stored == blockSize → сырой блок;
  короче → один zlib-поток (2-байтовая «шапка» из formats.md §5 — это
  CMF/FLG самого zlib), допуск produced <= blockSize — непадденный хвост
  Sony добивается нулями на уровне кэша блока.
- `pkgExfat.{h,cpp}` — exFAT-ридер поверх `PkgPfsReader::MountSource`,
  clean-room по публичной спеке Microsoft (rev 1.0): boot-сектор, FAT u32,
  кластерный heap, диренты 0x83/0x81/0x82/0x85/0xC0/0xC1, NoFatChain, имена
  UTF-16LE → UTF-8, сравнение ASCII case-insensitive. Интерфейс зеркалит
  `InnerPfsReader`: Find/List/Read, id = индекс узла, ленивая материализация
  листингов, кэш последней цепочки для последовательных чтений.
- `pkgFfpfscReader.{h,cpp}` — `OpenFfpfscArchive`: ParseFpkgHeader →
  OuterPfs::Open → поиск PFSC-файла в uroot по магику (имя не важно; mkpfs
  называет `<titleId>.exfat`) → `PfscMountSource` (таблица (blockCount+1) u64
  в памяти; blockCount = logicalSize/blockSize, иначе монотонный префикс
  таблицы — у mkpfs она добита нулями до dataStart, размер таблицы ≠ числу
  блоков; кэш одного блока, zero-fill хвоста) → `ExfatReader::Open` → выбор
  корня архива: `app0`, иначе корень exFAT, приоритет — где лежит eboot.bin
  (паттерн `OpenFpkgArchive`). Ошибки — printf в stdout, как у FPKG-бэкенда.

## Проверки сборки в этой среде
- Нет cmake и сабмодуля zarchive: все новые/изменённые TU прогнаны
  `g++ -std=c++20 -fsyntax-only -Wall -Wextra` (0 предупреждений;
  единственное предупреждение в archive.cpp — предсуществующий
  `-Wmissing-field-initializers` в ParsePath из HEAD). KAT- и оба smoke-теста
  скомпилированы и пройдены напрямую g++ (оба smoke — дополнительно под
  ASan+UBSan, 0 ошибок). CMake-режим FFPFSC-теста (с реальным `File`)
  проверен `-fsyntax-only` с `KYTY_PKGFFPFSC_SMOKE_LINKS_COMMON=1`.
- Изменения CMake (zlib в 3rdparty, линковка common, цель
  `pkg_ffpfsc_smoke_tests`) в этой среде не собирались — нет cmake; **позже
  полностью закрыты GitHub Actions** (см. ниже).

## Сборка и тесты на GitHub Actions

Ветка собирается workflow «Build and Release KytyPS5» (dispatch на
`feature/pkg-ffpfsc-archives`, прогон
https://github.com/xroftos/nhl27-pc-faceoff/actions/runs/51754887572):
Windows (clang-cl, MSVC STL) и Linux (clang, ubuntu-24.04), полная CMake-сборка
с zlib FetchContent, ctest на обеих платформах — **100% Passed** (18/18 Linux,
16/16 Windows), включая `pkg_crypto`, `pkg_fpkg_smoke`, `pkg_ffpfsc_smoke`.
Release-джоба публикует готовые архивы:
https://github.com/xroftos/nhl27-pc-faceoff/releases/tag/KytyPS5-2026-12-25-1e1c5f6
(`…-Windows-x64.zip`, `…-Linux-x86_64.tar.gz`).

Workflow унаследован от ветки `opt/nhl27-fixes` и до этого **не запускался
ни разу** (0 runs и у апстрима), поэтому по ходу первых прогонов чинились
его собственные мины — коммиты `09835a1`, `702228c`, `6e7dcf7`, `dc80b50`,
`3a1de24`, `1e1c5f6`:
- pkg-тесты добавлены в Build/ctest-шаги и зарегистрированы в ctest;
  `pkgKraken` портирован с `__builtin_*` на `std::countl_zero`/ручные
  перестановки (чистый MSVC);
- портабельные пути в тестах (`path::c_str()` — `wchar_t*` на Windows);
- zlib-таргет без gz*-файлов (их POSIX-вызовы не собираются без родного
  configure zlib);
- `host_input_tests` линкует CrossCreaseNet + стабы оверлея/пайпа;
- `-fexceptions` для CrossCreaseNet и `src/libs/crosscrease*.cpp` на Linux;
- `m_prefault` (Windows-only member) — под `KYTY_PLATFORM`-гвардом;
- `environ` — `extern "C"` на файловом уровне (анонимный неймспейс давал
  внутреннюю линковку и undefined reference).

## Что осталось

| Этап | Что нужно | Статус |
|------|-----------|--------|
| 1 | pkgKraken-порт | ✅ `ba3f04e` |
| 2 | Автотест Kraken (фикстуры из реального образа) | ⬜ нужен реальный образ |
| 3 | Внешний S32 + внутренний PFSv2 + NAPS | ✅ написано + ✅ end-to-end smoke-тест (синтетический FPKG, ASan-clean); ⬜ валидация на реальном FPKG |
| 4 | FFPFSC: PFSC + exFAT + бэкенд | ✅ написано + ✅ end-to-end smoke-тест (5 сцен, ASan-clean); ⬜ валидация на реальном FFPFSC |
| 5 | CNT-записи пака (sce_sys вне PFS → члены архива) | ⬜ (сейчас param.json вне PFS недоступен — эмулятор стартует с дефолтами) |
| 6 | Полная сборка | ✅ GitHub Actions: релиз `KytyPS5-2026-12-25-1e1c5f6` (Windows+Linux, 100% ctest); ⬜ прогон реального образа NHL 27 на машине пользователя |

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
- FFPFSC: реальных файлов в среде нет — все факты из mkpfs (encoder/decoder,
  consts) и exfat_writer.py. Сцено-лейаут PFSC первичен (оба рабочих
  конвертера сцены пишут его; сдвинутый из formats.md §5 — фолбэк по
  структурным проверкам), blockCount — из logicalSize/blockSize, поскольку у
  mkpfs таблица добита нулями до dataStart. Смоук-тест покрывает обе ветки
  лейаута, NoFatChain, packed/padded таблицы и частичный последний блок;
  непокрытое (несколько PFSC-файлов в uroot, большие тома, фрагментированные
  цепочки) закроет валидация на реальном образе.
- exFAT-ридер — подмножество спеки, достаточное для монтирования тома:
  только чтение, нет записи/дефрагментации/UTC-таймстемпов.

### Лицензии
- Всё новое — GPL-2.0 (форк); форматные знания — из faceoff-pkg RE.
- MIT-референсы (pearlxcore/ProsperoPkgTool) — clean-room порт идей, код
  GPL-источников не копировался. `docs/faceoff-pkg/license.md` — детали.
- zlib (v1.3.1, Jean-loup Gailly / Mark Adler) — пермиссивная zlib license;
  подключён FetchContent'ом в 3rdparty, лицензия ставится в `licenses/zlib`
  при install.

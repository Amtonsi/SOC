# Готовый образ помощника SOC 0.1.0

На CentOS Stream 10 x86_64 помощник запускается отдельным контейнером Docker. Собирать программу и устанавливать дополнительные пакеты Python не нужно. Модель работает на CPU. Она выбирает тему вопроса. Ответ формируется из материалов SOC и выбранных данных. Действия на сервере и оборудовании выполняет администратор вручную.

## Файлы

Скачайте материалы из [выпуска SOC 0.1.6](https://github.com/Amtonsi/SOC/releases/tag/v0.1.6) на подключённой машине. Убедитесь, что это репозиторий `Amtonsi/SOC` и нужный тег. Сверьте SHA-256 по доверенному экземпляру [ведомости](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/SHA256SUMS). В закрытую сеть перенесите проверенные файлы по регламенту площадки.

| Файл | Назначение |
| --- | --- |
| [SOC-Advisor-0.1.0.zip](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/SOC-Advisor-0.1.0.zip) | Compose, исходники, инструкции и учебные примеры |
| [SOC-Advisor-0.1.0-linux-amd64.tar.gz](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/SOC-Advisor-0.1.0-linux-amd64.tar.gz) | Архив `docker image save` с образом `soc/advisor:0.1.0`, 60 225 928 байт |
| [Qwen3.5-0.8B-Q8_0.gguf](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/Qwen3.5-0.8B-Q8_0.gguf) | Модель для текстовых запросов, 811 843 840 байт |

Проверенные суммы SHA-256 двух больших файлов приведены в [описании образа](image.lock.json) и [описании модели](models.lock.json).

```text
f5b95599d48be47e2fab76820de43be42d80c3b895744250274fc906016d7713  SOC-Advisor-0.1.0-linux-amd64.tar.gz
0ad885ffd4bb022fc4f0d33a3308fa108ef8613159d3b3a67e23abca056b7a6c  Qwen3.5-0.8B-Q8_0.gguf
```

Файл модели монтируется отдельно в режиме чтения. Образ включает Python, библиотеки CPU, программу и синтетические примеры. Выпуск также содержит [лицензию модели](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/Apache-2.0.txt), [уведомления об авторских правах](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/SOC-Advisor-0.1.0-licenses.zip) и [исходники компонентов](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/SOC-Advisor-0.1.0-sources.zip). Сохраните эти материалы вместе с поставкой.

## Проверка перед загрузкой

В примере каталог `/mnt/transfer/media` принадлежит администратору. До распаковки ZIP проверьте три файла. Сверка с ведомостью из того же источника помогает обнаружить повреждение при переносе. Происхождение поставки проверяйте отдельно.

```sh
set -eu
media=/mnt/transfer/media
cd "$media"
for f in SOC-Advisor-0.1.0.zip SOC-Advisor-0.1.0-linux-amd64.tar.gz Qwen3.5-0.8B-Q8_0.gguf
do
  awk -v name="$f" '$2==name {print}' SHA256SUMS | sha256sum -c -
done
```

Распакуйте ZIP в отдельный новый каталог `/mnt/transfer/SOC`. Если получили локальный комплект с уже распакованными файлами, используйте его каталог `source` и каталог `media`.

Нужны Python 3.12 или новее на хосте, Docker Engine, Compose и свободное место для образа и копии модели. Объём файла модели не определяет требования к ОЗУ. Для контейнера установлены пределы 1536 МиБ памяти, 2 CPU и 48 процессов. Для SOC и ОС оставьте собственный запас. Используйте отдельную группу допущенных операторов. В примере это `soc-advisor-readers`. UID и GID 11010 должны быть свободны на хосте. Схема проверяется в обычном режиме Docker на стенде с SELinux Enforcing.

Из административной сессии выполните проверку [образа и Compose](image.lock.json) и [модели](models.lock.json). Подкоманда подготовки создаёт новый каталог. Там будут только проверенные Compose и модель. Сборка и загрузка образа на этом шаге отсутствуют.

```sh
set -eu
media=/mnt/transfer/media
src=/mnt/transfer/SOC/laboratory/advisor
work=/var/lib/soc-advisor-demo
cd "$src"
python3 -B ready.py "$media" --prepare "$work"
```

Для дополнительной проверки слоёв используйте `python3.14 -B ready.py "$media" --audit`. Проверка доступна до загрузки на отдельном компьютере. Она сверяет идентификатор образа, четыре исходных слоя, [состав библиотек](cpu.lock.json), 17 файлов приложения и настройки контейнера. Она не обращается к Docker. Описание проверки и результаты приведены в [протоколе](VERIFICATION.md).

## Первый запуск

Оставьте переменные из предыдущего шага в той же оболочке. Если образ или каталог уже существуют, установите их происхождение до продолжения. Используйте отдельный тестовый сервер без одноимённого проекта Compose.

```sh
set -eu
tag=soc/advisor:0.1.0
group=soc-advisor-readers
getent group "$group" >/dev/null
if getent passwd 11010 >/dev/null || getent group 11010 >/dev/null
then
  echo 'UID or GID 11010 already in use' >&2
  exit 1
fi
test ! -e /run/soc-advisor
test ! -L /run/soc-advisor
docker info >/dev/null
images=$(docker image ls -q --filter reference="$tag") || exit 1
containers=$(docker ps -aq --filter label=com.docker.compose.project=soc-advisor) || exit 1
test -z "$images"
test -z "$containers"
expected=$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["imageId"])' "$src/image.lock.json")
config_id=$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["configId"])' "$src/image.lock.json")
cd "$work"
docker compose -f compose.yaml config --quiet
docker image load --input "$media/SOC-Advisor-0.1.0-linux-amd64.tar.gz"
actual=$(docker image inspect --format '{{.Id}}' "$tag")
if test "$actual" != "$expected" && test "$actual" != "$config_id"
then
  echo 'Image ID differs from image.lock.json' >&2
  exit 1
fi
install -d -m 2750 -o 11010 -g "$group" /run/soc-advisor
docker compose -f compose.yaml up -d --no-build --pull never assistant
docker compose -f compose.yaml ps
```

В файле `image.lock.json` указаны два разных значения. Поле `imageId` соответствует манифесту образа на проверенной машине с [хранилищем containerd](https://docs.docker.com/engine/storage/containerd/). Поле `configId` соответствует объекту конфигурации из [манифеста OCI](https://github.com/opencontainers/image-spec/blob/main/manifest.md). Для хранилища, которое показывает идентификатор конфигурации, допускается это второе значение. Проверка суммы архива обязательна в обоих случаях.

Дождитесь появления сокета. Сверьте группу и права до подключения оператора.

```sh
for i in $(seq 1 50)
do
  if test -S /run/soc-advisor/advisor.sock
  then
    break
  fi
  sleep 1
done
test -S /run/soc-advisor/advisor.sock
test "$(stat -c '%a %u %G' /run/soc-advisor/advisor.sock)" = "660 11010 $group"
python3 -B "$src/smoke.py" --docker
```

Дождитесь двух строк `PASS` и нулевого кода возврата `smoke.py`. Первая строка подтверждает изоляцию контейнера, вторая — проверки правил, ответов и отказов. При повторной проверке перейдите в каталог с подготовленным `compose.yaml` и укажите в `src` путь к распакованным исходникам помощника.

Контейнер работает без внешней сети и опубликованных портов. На АРМ откройте разрешённый SSH-туннель к сокету. Используйте свою учётную запись из выделенной группы и проверенный ключ хоста. Приведённый адрес замените адресом стенда.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8846:/run/soc-advisor/advisor.sock operator@soc.example.test
```

Откройте `http://127.0.0.1:8846/` на этом АРМ. Выберите учебную карточку и задайте вопрос «Что передать второй линии SOC?». Проверьте время, источники и ограничения вывода по [практикуму](SHIFT.md). Для проверки завершите сеанс туннеля и убедитесь, что локальный адрес больше недоступен.

## Остановка и другие варианты

В каталоге `/var/lib/soc-advisor-demo` выполните `docker compose -f compose.yaml down`. Затем выполните `docker compose -f compose.yaml ps -aq`. Убедитесь, что обе команды завершились успешно и вторая не вывела идентификаторов. Образ, файл модели и настройки останутся на диске. Автозапуск выключен. Для повторного запуска сверьте права каталога сокета и идентификатор образа. После перезагрузки хоста каталог в `/run` создайте заново с теми же параметрами. Если после остановки остался сокет, проверьте его тип, владельца и группу. Программа заново создаёт свой сокет при старте. Если обнаружили неожиданный файл, остановитесь и выясните его происхождение. Выполните из рабочего каталога `docker compose -f compose.yaml up -d --no-build --pull never assistant`. Дождитесь ответа службы и повторите проверки прав и `smoke.py`. Не меняйте права системных каталогов для устранения ошибок доступа.

[Архив зависимостей](https://github.com/Amtonsi/SOC/releases/download/v0.1.6/SOC-Advisor-0.1.0-runtime.zip) нужен для отдельной демонстрации на Windows или сборки из исходников. Для локальной сборки на Linux понадобится также базовый образ из комплекта SOC. Подробности приведены в [руководстве](README.md) и [ограничениях](SECURITY.md).

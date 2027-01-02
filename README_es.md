# Murimaru ($MRMR)

Murimaru es una blockchain de capa 1 que además sostiene una red cebolla privada **sin nodos de salida**: el
tráfico nace y muere dentro de la red. Los relevos ganan **$MRMR** por cursar tráfico real y pagado (Proof of
Bandwidth), y los que el comité mide como mejores producen y finalizan los bloques.

- **Poscuántica por regla:** toda firma e intercambio de claves es híbrido o poscuántico puro, nunca clásico solo
  (ML-DSA, ML-KEM, MatRiCT+).
- **Dos capas de dinero:** Terumaru, la pública, y Himemaru, una capa privada y opcional que oculta saldos y pagos.
- **Sitios sin nombre o con nombre:** direcciones `.muri32` / `.maru32` gratis, derivadas de una clave, y nombres
  `.muri` / `.maru` registrados en la cadena.

El diseño está en el [whitepaper](docs/murimaru-whitepaper-v1.0.md) (en inglés) y el motivo de cada decisión, en
[DECISIONS_es.md](DECISIONS_es.md). Sitio: <https://www.murimaru.xyz>. Versión en inglés: [README.md](README.md).

> **Estado: desarrollo y testnet pública.** Nada de esto tuvo auditoría, la moneda de prueba no vale nada y la red
> no debe usarse para nada que tenga que quedar en secreto.

El código está en inglés: nombres, comentarios y mensajes de los programas. `murimaru` habla inglés por defecto y
español con `--lang es` (o `MURIMARU_LANG=es`).

## Sumarse a la red de prueba

La primera testnet pública es **TesutonettoWAN** (moneda **tMRMR1**). Vuelve a empezar cada 8 días como una ronda
nueva y numerada, para que nadie la use de hosting gratis; los nodos y los relevos pasan solos a la ronda
siguiente. Más adelante habrá una testnet estable, TesutonettoTSUU (tMRMR2).

La guía para quien quiera poner un nodo o un relevo está en [docs/tesutonetto-wan.md](docs/tesutonetto-wan.md)
(en inglés).

## Workspace

| Crate | Contenido |
|---|---|
| `mr-addr` | direcciones `.muri32` / `.maru32` (vectores generados por la referencia en Python) |
| `mr-crypto` | handshake híbrido X25519 + ML-KEM-768, claves de introducción, cifrado por capas |
| `mr-cell` | celdas de 1.344 B con bloque ancho y cadena de MAC por salto, circuitos telescópicos, introducción/encuentro/empalme, almacén de descriptores en los relevos |
| `mr-desc` | descriptores de servicio: firma ML-DSA-44, token por punto de introducción, cifrado por época, anillo |
| `mr-net` | transporte entre vecinos con libp2p (TCP + TLS 1.3 con X25519MLKEM768 + Yamux), con cada enlace autenticado también con ML-DSA-44, y tramas de celda |
| `mr-node` | runtime de la red: directorio de relevos, relevo (gratuito o con cobro) y cliente sobre `mr-net`; binarios `mr-relay`, `mr-service`, `mr-client` |
| `mr-hs` | servicio y cliente de servicios ocultos + simulador en proceso; pruebas de extremo a extremo |
| `mr-chain` | lógica pura de la cadena (sin Substrate): emisión, fianzas, Proof of Bandwidth, quema, comité y nombres `.muri` / `.maru` |
| `mr-id` | identidad de relevo (Ed25519 + ML-DSA-44) y prueba de posesión para registrarlo |
| `mr-account` | cuentas de Terumaru: firma Ed25519 + ML-DSA-44 y direcciones `T…` / `tT…` |
| `mr-matrict` | motor de MatRiCT+ (C de `xian-matrict`) con envoltorio seguro |
| `mr-himemaru` | formato de Himemaru: depósitos, pagos, retiros, facturas `tH…` y billetera |
| `chain/runtime`, `chain/node` | la cadena y su nodo (workspace aparte) |
| `chain/client` | la orden `murimaru`: relevos, sitios, nombres y visitas, con la red y la cadena unidas |
| `chain/pallet-mr-names` | registro de nombres |
| `chain/pallet-mr-relays` | alta de relevos, fianza, retiro diferido y penalizaciones |
| `chain/pallet-mr-bandwidth` | Proof of Bandwidth: canales de pago y bolsas, puntuación, recompensas y comité |
| `chain/pallet-mr-committee` | el comité produce por turnos y vota la finalidad; castigo de la doble firma |
| `chain/mr-block-key`, `chain/pallet-mr-finality` | clave de bloque ML-DSA-44 para Substrate, y finalidad por puntos de control |
| `chain/pallet-mr-beacon` | semilla de época: el comité se compromete a un secreto y lo revela |
| `chain/himemaru-host`, `chain/pallet-mr-himemaru` | la reserva de Himemaru; el nodo verifica las pruebas |
| `chain/pallet-mr-network` | qué red es (principal, de prueba o de desarrollo) y cuándo termina la ronda de prueba |

## Compilar

Hacen falta Rust, `clang`, `protoc`, `patch` y el objetivo `wasm32v1-none`.

    scripts/patches.sh                          # una vez: arma chain/vendor/ (litep2p con el paso poscuántico)
    cargo test --workspace                      # los crates de la red
    cd chain
    cargo test                                  # los pallets; la primera vez tarda unos minutos
    cargo build --release -p murimaru-node -p murimaru-client

`scripts/patches.sh` toma el `litep2p` 0.18.0 exacto de crates.io, comprueba su SHA-256 y le aplica
`chain/patches/litep2p-0.18.0.patch`. El repositorio lleva solo el parche (DECISIONS B101). Hay que volver a
correrlo si cambia un parche.

Para los binarios de la versión publicada está `scripts/compile.sh`: compila en un contenedor Alpine (solo hace
falta Docker o Podman) y deja en `release/` binarios estáticos que andan en cualquier Linux, con `SHA256SUMS`.
Por defecto arma solo `murimaru`; `scripts/compile.sh node` arma también el nodo, en
`release/murimaru-node.new`, que nunca se publica solo: el nodo lleva el runtime, y el runtime va en el génesis.
`--upload` sube `murimaru` y `SHA256SUMS` al Release de GitHub.

Otras comprobaciones:

    (cd chain && cargo check --target wasm32v1-none --no-default-features)   # como lo usará la cadena
    cargo run --release -p mr-chain --example economy   # simulador económico
    python3 reference/addr_ref.py                       # direcciones y sus vectores
    python3 reference/circuit_ref.py                    # lógica del circuito
    python3 reference/desc_ref.py                       # tamaños del descriptor y selección en el anillo
    python3 reference/chain_ref.py                      # emisión y peso W, vectores de mr-chain
    python3 reference/rendezvous_ref.py                 # introducción, encuentro y empalme

Las referencias en Python son la fuente de verdad de formatos y comportamiento: si cambia un formato, se cambia
primero ahí.

## Todo junto

    scripts/demo-union.sh                   # deja el proxy y el panel en marcha
    scripts/demo-union.sh --check           # comprueba todo y termina (unos 7 minutos)
    scripts/demo-union.sh --check --full    # además cierra la bolsa de pagos (hasta 10 minutos más)

Arranca una cadena de desarrollo, seis relevos registrados en ella y un sitio con nombre, `example.muri`. La
visita encuentra el sitio por su nombre, llega por seis saltos cifrados y le paga a cada relevo en moneda de
prueba, desde Himemaru: la cadena no ve qué cuenta pagó.

### A quién se le paga y desde dónde

**Por defecto, a los relevos se les paga desde Himemaru.** La primera vez que hace falta, el programa carga una
*bolsa* de créditos con un gasto privado (1,6384 MRMR y 0,031 de comisión, que salen del mismo gasto) y con ella
abre y recarga los canales. Ninguna cuenta firma esas transacciones. Hace falta saldo privado (`murimaru shield`,
abajo); si no hay, avisa y no paga desde la cuenta. Para pagar desde la cuenta, a la vista,
`--pay-from terumaru`. `murimaru channels --close yes` cierra los canales y después la bolsa: lo que sobra vuelve
a Himemaru en una nota nueva.

A mano, con un nodo en marcha:

    murimaru account --data ./yo                          # crea una cuenta; hay que enviarle monedas
    murimaru shield  --data ./yo --amount "6 MRMR" --split 4  # saldo privado para pagar a los relevos
    murimaru relay   --data ./r1 --listen /ip4/127.0.0.1/tcp/9101    # hacen falta seis, cada uno con su carpeta
    murimaru service --data ./sitio --folder ./mi-carpeta
    murimaru name example.muri --data ./sitio
    murimaru proxy   --data ./yo                          # el navegador, con todos los sitios
    murimaru visit example.muri --data ./yo               # o uno solo, sin tocar el navegador
    murimaru help

La carpeta de datos (`./murimaru-data` por defecto) guarda la cuenta y las claves. **Es privada: nunca la subas
al repositorio.**

### El navegador

`murimaru proxy` deja dos puertos locales: el proxy HTTP en `127.0.0.1:4321` y el panel en
<http://127.0.0.1:3210>, en inglés, con el español a un clic (o `--lang es`, que vale también para las páginas
del proxy). Puesto el proxy en el navegador, se entra a los sitios escribiendo su dirección entera,
`http://example.muri/`. En Firefox está en Ajustes, Configuración de red; Chrome se arranca con
`--proxy-server="http://127.0.0.1:4321"`. Conviene un navegador aparte, o una extensión que mande por ahí solo
`*.muri` y `*.maru`.

**Por ese puerto no se sale a internet.** No es que la salida esté apagada: la red no tiene nodos de salida, así
que cualquier otra dirección se rechaza antes de salir de la máquina. Una página de un sitio tampoco puede pedir
nada afuera, que delataría a quien la mira. El panel muestra cómo está la red, los relevos, los sitios visitados
y los canales de pago; solo lo abre quien escribe su dirección en el navegador.

## La cadena

`chain/runtime` es la cadena completa y `chain/node`, su nodo. Con `--tmp` todo se borra al cerrar.

    ./target/release/murimaru-node --dev --tmp          # en chain/

La red entre nodos es híbrida (Noise + ML-KEM-768, firmas Ed25519 + ML-DSA-44; DECISIONS B101). Al arrancar, el
nodo muestra su «Hybrid node identifier»: es lo que va en `pqBootnodes` del chain spec si es un bootnode.

Con el nodo en marcha se puede explorar desde https://polkadot.js.org/apps/?rpc=ws://127.0.0.1:9944. En
desarrollo Alice tiene los fondos y es la administradora. **Polkadot.js sirve para mirar, pero no puede firmar**:
las cuentas firman con Ed25519 y ML-DSA-44 a la vez, así que para enviar está `murimaru send`, que también acepta
direcciones en el formato de Polkadot.js (`5…`).

### Poner en marcha el servidor de TesutonettoWAN

La testnet pública va por rondas de 8 días (DECISIONS B102). En el servidor, una sola vez:

    murimaru-node key generate-node-key --file /var/lib/murimaru/node-key   # muestra el PeerId
    murimaru-node block-key --keystore-path /var/lib/murimaru/keys          # muestra la clave de bloque
    murimaru address --data /var/lib/murimaru/admin                          # crea el admin (tT…)

Con eso se completa `chain/node/tesutonetto-wan.json`: `authority` (la clave de bloque), `admin` y `auditor` (la
dirección `tT…`), `launch_ms` (inicio de la ronda 1, en milisegundos Unix) y el bootnode
(`/dns/<nombre>/tcp/30333/p2p/<PeerId>` con su identificador híbrido). Mientras la plantilla tenga marcadores
`FILL`, el nodo no arranca. Se recompila el nodo y se arranca:

    murimaru-node --chain tesutonetto-wan --validator \
      --base-path /var/lib/murimaru/node \
      --keystore-path /var/lib/murimaru/keys \
      --node-key-file /var/lib/murimaru/node-key \
      --listen-addr /ip4/0.0.0.0/tcp/30333
    murimaru faucet --data /var/lib/murimaru/admin --listen 127.0.0.1:8080

Siempre la misma `--keystore-path` y la misma `--node-key-file`: cada ronda tiene su carpeta de cadena y la
identidad del bootnode no puede cambiar. El grifo escucha en local: conviene publicarlo con un proxy web (Caddy o
nginx, con HTTPS) y `--behind-proxy yes`. Las claves y la carpeta del admin quedan en el servidor, nunca en el
repositorio.

También hay una billetera en una ventana (GTK 4, Linux): saldo y envíos, Himemaru y nombres, con la misma
cuenta y carpeta que las órdenes (DECISIONS B109). Se compila en tu computadora con `scripts/compile.sh wallet`
(en Arch: `sudo pacman -S gtk4 base-devel`) y se abre con `murimaru-wallet`, o se baja del Release.
`scripts/linux/xyz.murimaru.Wallet.desktop` la pone en el menú del escritorio:

    install -Dm755 release/murimaru-wallet ~/.local/bin/murimaru-wallet
    install -Dm644 scripts/linux/xyz.murimaru.Wallet.desktop ~/.local/share/applications/xyz.murimaru.Wallet.desktop

El explorador de bloques lee el mismo nodo y muestra bloques, cuentas, relevos y nombres, en inglés o en español
(DECISIONS B107). Solo lee datos públicos, así que se puede publicar de la misma forma:

    murimaru explorer --listen 127.0.0.1:8788 --lang es

### Cuentas

Las cuentas firman con **Ed25519 y ML-DSA-44 a la vez** (`mr-account`), igual que los relevos: una computadora
cuántica no alcanza para gastar, y si ML-DSA fallara, queda Ed25519. A los relevos se les paga con vales que firma
una clave ML-DSA-44 propia de cada canal. Las direcciones son propias: `T…` en la red principal y `tT…` en las de
prueba, con la red dentro del checksum.

    murimaru account --data ./yo      # Account: tTg5i5iz3awqz6hkzj7qyzudfwzxfjrnjy55kh3tnlaqkufimptcb65iac

En desarrollo, un archivo de cuenta con `//Alice` da la cuenta de Alice.

### Himemaru, la capa privada

Además de Terumaru, la capa pública, está **Himemaru**: saldos y pagos ocultos, como MWEB en Litecoin, con
**MatRiCT+**, que también es poscuántico. Es opcional: se pasa saldo a la reserva, se paga en privado y se retira
cuando se quiere. Un pago no dice qué notas gasta ni cuánto mueve.

    murimaru shield --amount "50 MRMR"                       # pasa saldo a notas privadas
    murimaru invoice --data ./carol                          # Carol da una factura tH… (un solo pago)
    murimaru pay ./carol/invoice-0.txt --amount "12 MRMR"    # se le paga en privado
    murimaru private --data ./carol                          # Private balance: 12 MRMR in 1 note
    murimaru unshield --amount "5 MRMR" --data ./carol       # lo pasa a su cuenta

`scripts/demo-himemaru.sh --check` lo hace todo en un nodo de desarrollo. Cada pago se esconde entre 100 notas de
la reserva, así que hacen falta al menos 100 notas depositadas antes del primero. **Solo para redes de prueba**
hasta una revisión independiente de MatRiCT+. Detalles y límites conocidos: DECISIONS B84 y B85.

### Llegar a la cadena por la red

Sin `--node`, `murimaru` usa el nodo de esta computadora si hay uno y, si no, llega solo a TesutonettoWAN por
la puerta de arranque de uno de sus relevos (DECISIONS B106). La cuenta vive en `~/.murimaru` salvo que
`--data` diga otra cosa, así que desde cualquier computadora alcanza con:

    murimaru account
    murimaru send tT… --amount "5 tMRMR1"

Las puertas salen de una lista que firma el grifo (`gates.txt`); pregunta a varias a la vez y comprueba que coinciden sobre la cadena (DECISIONS B108). El relevo de la puerta ve tu IP. Para ocultarla, se va al sitio de un nodo por la red de Murimaru (DECISIONS
B99):

    murimaru relay --gateway yes                         # un relevo abre la puerta de arranque e imprime su línea
    murimaru service --node-rpc yes                      # junto al nodo: publica el acceso como sitio .muri32
    murimaru private --node <dirección>.muri32 --bootstrap ./bootstrap

`./bootstrap` tiene las líneas `relay ...` de los relevos de arranque. El primer paso pasa gratis (con tope) por
uno de ellos para cargar una bolsa de acceso; el resto va pagado hacia el sitio del nodo. Hace falta saldo
privado.

### Los relevos producen los bloques

    scripts/demo-comite.sh            # unos 9 minutos hasta que los relevos toman el control
    scripts/demo-comite.sh --check    # además comprueba todo y termina (unos 15 minutos)

Arranca seis relevos, cuatro con su propio nodo y uno lento a propósito. En la primera época Alice los mide con
tráfico real; al cerrarla el comité los elige y se apaga todo lo de Alice. La cadena sigue sin ella, y los relevos
se miden entre ellos.

A mano, cada relevo con su propio nodo:

    murimaru-node --chain dev --validator --base-path ./nodo --bootnodes <dirección de otro nodo>
    murimaru relay --data ./r1 --blocks yes
    murimaru producers
    murimaru measures        # velocidad y disponibilidad medidas de cada relevo
    murimaru audit           # solo con una cuenta auditora del génesis, hasta que haya comité

Un relevo del comité mide a los demás sin que haya que hacer nada, y paga esas sondas: conviene dejarle algunos
MRMR además de la fianza. Si no mide, no cobra los bloques de esa época.

Dos cuidados: **nunca copiar la carpeta de un nodo productor para tener dos en marcha**, porque firmarían dos
veces y el relevo perdería el 20 % de la fianza; y no exponer a internet el puerto RPC de ese nodo.

**Consenso poscuántico.** No hay BABE ni GRANDPA: el comité produce por turnos (Aura) y finaliza con puntos de
control que vota (`pallet-mr-finality`, como Casper FFG), todo firmado con su **clave de bloque ML-DSA-44**
(`mr-block-key`), que el nodo guarda en `keystore/ml-dsa/`. Cada 50 bloques (5 en desarrollo) hay un punto de
control; cuando lo votan dos tercios del comité queda justificado, y el anterior queda firme. Un bloque queda
firme entre 5 y 10 minutos después. El nodo vota y finaliza solo, y denuncia a quien selle dos bloques en el mismo
turno o firme dos votos contradictorios. También aporta a la **semilla de época** (`pallet-mr-beacon`), que decide
qué relevos guardan cada descriptor: el comité se compromete a un secreto en la primera mitad de cada época y lo
revela en la segunda. Quien se compromete y no revela pierde la recompensa de esa época y queda fuera del próximo
comité; la fianza no se toca.

Prueba automática de todo el ciclo (unos 6 minutos):

    cargo build --release -p mr-node --bin mr-relay     # en la raíz
    cd chain/e2e && npm install && npm test

## Límites conocidos

- Contra el *tagging* (un relevo marca una celda y un cómplice la reconoce más adelante), cada celda va con cifrado
  de bloque ancho y una etiqueta encadenada por salto: ver `mr-cell/src/relay_cell.rs`.
- Publicar un descriptor todavía no cuesta nada, así que quien conoce una dirección puede llenar su posición y
  desplazar el descriptor real: prueba `known_limitation_flooding_a_position_evicts_the_real_descriptor` en
  `mr-hs`.
- Todavía no hay relleno ni tráfico de cobertura: los tiempos y volúmenes se ven. Como toda red de baja latencia,
  Murimaru no protege frente a quien mire los dos extremos del tráfico de una persona.
- Los pesos son provisionales hasta los benchmarks; MatRiCT+, `ml-kem` y `ml-dsa` no tuvieron revisión
  independiente.

La lista completa, con sus motivos, está en el whitepaper y en [DECISIONS_es.md](DECISIONS_es.md).

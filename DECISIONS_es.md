# Registro de decisiones y hallazgos

Archivo vivo, con el motivo de cada decisión de diseño y lo que mostraron el código y las simulaciones. El
**whitepaper 1.0** (`docs/murimaru-whitepaper-v1.0.md`) recoge todo lo registrado hasta B105 (lo de B106 en adelante va a la próxima versión); lo que se
agregue después pasa al whitepaper en su próxima versión. Las secciones A y B conservan la historia: algunas
entradas viejas quedaron reemplazadas por otras más nuevas, y lo dicen.

Versión en inglés: `DECISIONS.md`, con la misma numeración (el código cita las entradas como «DECISIONS B101»).

## A. Ya en el whitepaper v0.5 (para no olvidar el motivo)

| Tema | Decisión | Motivo |
|---|---|---|
| Celdas | 1.280 B (1.252 de carga) | el handshake híbrido ocupa 1.120 B |
| Circuitos | telescópicos tipo Tor, no «estilo Sphinx» | baja latencia, bidireccional, flujos |
| Handshake | híbrido X25519 + ML-KEM-768 (se mantiene) | ML-KEM sin auditar; X25519 da el único secreto hacia adelante |
| Introducción | token secreto por punto de introducción, dentro del descriptor cifrado | el relevo no conoce la dirección y nadie puede ocupar el puesto de otro |
| Descriptor | 5.518 B cifrado, longitud fija, 8 ranuras, revisión, validez ≤ 4 épocas, sal | oculta nº de puntos; claves de sesión del servicio no estaban contadas |
| Anillo | posición de relevos con semilla de época de la cadena | evita fabricar relevos junto a un servicio objetivo |
| Firma | prefijo de dominio en el mensaje | `ml-dsa` 0.1.3 solo firma con contexto vacío |

## B. Hallazgos posteriores a v0.5 (pendientes de reflejar)

1. **Transporte de descriptores.** Un blob (5.518 B) no cabe en una celda: publicar = 5 celdas;
   pedir las 4 réplicas posibles de una posición ≈ 20 celdas. Comandos `DirPut`, `DirGet`,
   `DirChunk`, `DirAck` con fragmentación; el relevo comprueba la longitud exacta.
2. **Topes del almacén (provisionales).** 4 descriptores por posición, 4.096 posiciones por relevo,
   descarte del más antiguo, publicación idempotente.
3. **Limitación de spam demostrada.** Sin coste de publicación, quien conoce una dirección llena su
   posición y desplaza el descriptor real (descarte por antigüedad). Prueba
   `known_limitation_flooding_a_position_evicts_the_real_descriptor`; hay que invertirla cuando
   existan créditos de publicación (decisión 11).
4. **Circuitos por enlace.** Un relevo identifica circuitos por (enlace previo, `circ_id`); los
   `circ_id` hacia el siguiente salto los asigna el propio relevo. Error de colisión corregido.
5. **Claves de introducción.** `INTRODUCE1` cifra punto de encuentro y cookie con claves de un solo
   uso derivadas de DH(x, B) y del secreto de ML-KEM, sin esperar respuesta. Mide 1.232 de 1.252 B.
6. **Capa extremo a extremo = cuarto salto.** Sus claves se añaden al circuito como un salto más; el
   punto de encuentro empalma y solo conoce su capa. El servicio usa los roles invertidos.
7. **Tag de cada celda lo valida solo el destinatario** (límite tipo Tor, *tagging*); la integridad
   entre vecinos queda para el transporte cifrado (`libp2p`).
8. **Versiones fijadas con las que pasan las pruebas:** ml-kem 0.3.8, ml-dsa 0.1.3,
   x25519-dalek 2.0.1 (hay 3.0), blake3 1.8.x, sha3 0.10 en `mr-addr` (0.12 convive por ml-kem).
9. **Regla de nombres.** Con etiqueta máxima de 32 caracteres, «rechazar etiquetas con forma de
   dirección de 56» es redundante (ya aplicado en v0.5).
10. **La vuelta se valida por enlace.** `handle_from_next(from, celda)` indexa por (siguiente salto,
    `out_id`): un vecino que no es el siguiente salto del circuito no puede inyectar celdas aunque
    adivine el identificador.
11. **Dirección en la trama, no en la celda.** En un enlace real una celda con el mismo `circ_id` puede
    venir del salto anterior o del siguiente (los identificadores los eligen ambos lados); la trama
    lleva 1 byte de sentido (`Forward`/`Backward`) delante de la celda de 1.280 B: 1.281 B en total.
    Alternativa descartada: partir el espacio de identificadores por rol de enlace (como Tor).
12. **Reparto de responsabilidades red/celdas.** El transporte autentica y cifra el enlace y lleva
    tramas; todo lo demás (capas, MAC del destinatario, reconocimiento, introducción, encuentro)
    es del núcleo de celdas y no depende del transporte.
13. **Un flujo unidireccional por vecino y sentido** (protocolo `/murimaru/cell/1`, hoy `/2`: B96); responder a quien
    nos llamó reutiliza su conexión y no necesita su dirección.
14. **Versiones fijadas de libp2p:** `libp2p =0.56.0` y `libp2p-stream =0.4.0-alpha` (ambas sobre
    `libp2p-swarm 0.47`). Hay versiones más nuevas (`libp2p-stream 0.5.0-alpha` usa swarm 0.48) que
    habría que subir juntas.
15. **Directorio estático como sustituto de la cadena** (`mr-node::Directory`): relevos con
    (identificador, `PeerId`, dirección, claves de cebolla) y una semilla de época derivada de un
    «génesis». El identificador de enlace de un vecino es su `relay_id` si está en el directorio y un
    hash de su `PeerId` si no (cliente). El núcleo solo lo usa como clave opaca.
16. **Cliente de red con eventos en cola** (`mr-node::NetClient`): un transporte para varios
    circuitos; los eventos que no se esperan en ese momento se conservan (un servicio recibe
    `INTRODUCE2` mientras construye otros circuitos).
17. **Formato del directorio en disco (v1, texto):** `genesis <hex>` opcional y una línea
    `relay <relay_id> <PeerId> <multiaddr> <x25519> <ML-KEM ek>` por relevo (≈ 2,5 KB por línea por la
    clave ML-KEM). Cada relevo escribe su línea (`--entry-out`) y los relevos releen el archivo cada
    500 ms. Es provisional: la cadena lo sustituirá (decisión abierta 12: ¿guardar solo un compromiso
    de las claves de cebolla?).
18. **Binarios de demostración** (`mr-relay`, `mr-service`, `mr-client`, `scripts/demo-local.sh`):
    argumentos `--clave valor` sin dependencias externas. La identidad del servicio (y su dirección)
    se conserva en un archivo; **las claves de cebolla del relevo se regeneran en cada arranque**
    (pendiente: persistencia y rotación), por lo que tras reiniciar un relevo hay que publicar su
    línea nueva.
19. **Época de clave de cebolla en el handshake.** El mensaje del cliente empieza con la época (4 B):
    `HS_INIT_LEN` pasa de 1.120 a **1.124 B**; `INTRODUCE2` = 1.204 B; `INTRODUCE1` = **1.236 B** de
    1.252. La época entra en las transcripciones, así que una clave de otra época no sirve. **El
    whitepaper v0.5 aún dice 1.120 / 1.232**: corregir en la redacción final.
20. **Claves de cebolla deterministas por semilla y época** (`RelayOnionSecret::from_seed`): el relevo
    conserva identidad y claves al reiniciar y rota sin almacenar claves. Se aceptan la época vigente
    y la anterior (dos rotaciones y la vieja se destruye). La rotación no afecta a circuitos ya
    construidos. Época de clave en el relevo en marcha: `reloj / período` (creciente al reiniciar).
21. **Borrado de secretos al soltarlos** (`zeroize`) en claves de capa, estado del handshake, claves de
    cebolla y semilla del relevo. Es un esfuerzo razonable, no una garantía: Rust puede dejar copias
    temporales en pila o registros.
22. **Directorio como carpeta** (un archivo por relevo, escritura atómica, archivos ocultos ignorados) y
    la entrada con época de clave mayor sustituye a la anterior. El servicio relee la carpeta para
    no quedarse con claves viejas.

23. **`mr-chain`: lógica pura de la cadena**, sin Substrate, sin `std` y sin coma flotante. Emisión,
    fianzas, puntuación, reparto, quema, comité y nombres; todos los números en `params.rs`. Escrita
    con el whitepaper v0.1 y este registro, y **cotejada con la v0.4**. La v0.5 no se conserva: su
    sección 5.8 (simulación) queda sustituida por los puntos B26–B30 y `examples/economy.rs`.
24. **Suministro: 21.400.000 MRMR** (decisión del 25-12-2026; la v0.4 decía 2.140.000). Recompensas
    17.120.000; tesorería y arranque 2.140.000 cada una. Eras de 1.461 épocas de 24 h: la primera emite
    8.560.000 (≈ 5.859 MRMR por época, ≈ 0,41 por bloque) y la serie suma el total exacto. Afecta a las
    secciones 1, 5.6, 7 y al Anexo A.
25. **Peso exacto en enteros:** `W = ⌊(S²·B³)^(1/5)⌋`, con producto de 320 bits. Vectores generados por
    `reference/chain_ref.py`.
26. **El límite por demanda va por relevo, no solo en total.** Con límite global, el peso sublineal
    deja que un poco de autotráfico cobre de lo que queman los demás. Cada relevo cobra como máximo
    0,9 × lo quemado con su propio tráfico; así pierde cualquier grupo coludido, sea cual sea la quema.
27. **El comité se elige por capacidad medida (sondas), no por tráfico pagado.** Con el pagado, en una
    red de 151 relevos iguales y comité de 100, mover un 5 % más que los demás con autotráfico daba un
    puesto que rendía unas 9 veces lo que costaba. Matiza 5.7: la «B» de la elección es la
    de las sondas, así que su calidad pasa a ser crítica para el consenso.
28. **Quema fija del 10 %** de las tarifas de ancho de banda (decisión del 26-12-2026). Se probó una
    adaptativa de 10–50 % y no mejoraba el ingreso de los relevos (0,987 frente a 0,990 por MRMR de
    tarifa con 10.000 MRMR/día): solo acuñaba y quemaba más. Consecuencia del punto 26: tras el
    arranque, tarifas netas + emisión ≤ tarifas pagadas (sin contar lo de productores de bloque). Solo
    la emisión de arranque subvenciona de verdad.
29. **Buena parte de la emisión puede no salir nunca.** Con 1.000 MRMR/día de tarifas máximas se acuñan en
    10 años 3,9 / 4,8 / 6,5 / 9,0 M de 13,9 M programados con arranques de 1 / 2 / 4 / 8 años.
30. **Dividirse en muchas identidades es neutro en peso** (0,4 + 0,6 = 1), no desfavorable como sugiere
    5.7, y evita el tope por nodo. Contra eso solo quedan la fianza mínima y la diversidad.
31. **«Tope por cliente» (5.6) sin implementar:** es incompatible con créditos anónimos, porque nadie
    puede saber qué cliente emitió cada crédito.
32. **Arranque en el génesis.** Con un año de carencia para las dos asignaciones nadie tendría MRMR para
    la fianza. El arranque libera un 10 % en el génesis y el resto lineal a 4 años; la tesorería
    conserva la carencia.
33. **Nombres.** Un registro por etiqueta (la unicidad entre extensiones sale de la estructura);
    compromiso previo para todo registro, no solo para el par; subasta hasta 3 caracteres; el gemelo
    reclamado tarde paga el tiempo restante; se transfiere siempre junto al principal.
34. **Rotación con procesos separados verificada:** `ROTATE=3`, 8 relevos, un servicio y 8 clientes
    sucesivos durante unas 8 rotaciones, todos conectados.

35. **Destino de un nombre.** La v0.4 (6.1) guarda solo el hash de 32 bytes. Hace falta también el byte de
    versión: sin él no se sabe con qué esquema de firma reconstruir la dirección. `mr-chain` guarda la
    dirección validada y el pallet, sus 35 bytes (el checksum también detecta errores al enviarla).

36. **Los pallets no copian reglas.** Las reglas viven en `mr-chain` como métodos con cuerpo de un trait
    (`NameStore`, `Bank`); el simulador y el pallet solo aportan almacenamiento y dinero. Los pallets
    están en `chain/`, un workspace aparte, para que Substrate no pese sobre el resto.
37. **`pallet-mr-names`** (primer pallet): sin barrido por época (vencido = libre al consultarlo; una
    subasta terminada la adjudica cualquiera), 8 compromisos pendientes por cuenta, pujas en una cuenta
    de depósito que recibe el depósito existencial en el génesis. Pesos provisionales, sin
    *benchmarks*. Compila para wasm.

38. **Pagos directos primero, anónimos después** (decisión del 26-12-2026). Mientras tanto la cadena
    muestra quién paga a qué relevo: solo vale para pruebas, no para una red con usuarios reales.
39. **Identidad de relevo (`mr-id`, cierra C18).** `relay_id = SHA3-256("murimaru-relay-v1" ‖ ed25519 ‖
    ml_dsa_44)`. La clave Ed25519 es la del `PeerId`. El alta en la cadena exige firmar con **las dos**
    claves un mensaje que fija la cadena (hash de génesis) y la cuenta titular: no se puede registrar
    el relevo de otro ni copiar su prueba. Los `relay_id` anteriores cambian con la misma semilla.
40. **`pallet-mr-relays`**: alta, fianza, retiro diferido y penalización. Los retiros cumplidos los cobra
    `release`, que puede llamar cualquiera y paga al titular. La época es `bloque / epoch_blocks`.
    Penaliza `SlashOrigin` (administrador en desarrollo) hasta que haya pruebas de infracción.

41. **Pago directo por canales** (`pallet-mr-bandwidth`). El cliente deposita créditos a favor de **un**
    relevo y firma vales con el total acumulado; el relevo cobra con el último. Los vales se firman con
    una clave Ed25519 propia del canal, no con la de la wallet, y fijan la cadena y el número de canal,
    que no se reutiliza. Cerrar exige esperar 2 épocas para que el relevo alcance a cobrar. Un circuito
    de 3 saltos necesita 3 canales. No es privado (B38).
42. **Cierre de época por partes:** 25 relevos por bloque en tres fases (puntuar, pesar, pagar). Los
    datos van separados por época y el reparto usa una foto, así que los cambios durante el cierre no lo
    descuadran. Con épocas de 14.400 bloques caben unos 120.000 relevos. Una prueba compara el pallet
    con el simulador (60 relevos, 12 épocas): saldos, puntuaciones, comité y reserva idénticos.
43. **Compilar a wasm** exige la marca `substrate_runtime` (`chain/.cargo/config.toml`). Comprobado en
    `wasm32v1-none` con los tres pallets.

44. **Runtime y nodo de desarrollo** (`chain/runtime`, `chain/node`), sobre la plantilla oficial de
    Substrate. (Reemplazado por B60.) Bloques de 6 s con **Aura** y finalidad de GRANDPA, con autoridades fijas: el comité ya se
    elige, pero para que produzca bloques faltan las claves de sesión de los relevos y pasar a BABE. Por
    eso la parte de la emisión de los productores (20 %) queda sin emitir.
45. **Épocas de 50 bloques (5 min) en el nodo de desarrollo** (`fast-epochs`), en lugar de 24 h. Cada
    época emite lo mismo que un día real, así que el dinero corre unas 288 veces más rápido.
46. **Génesis sin dinero de más:** solo existe lo que el arranque desbloquea (214.000 MRMR); de ahí salen
    también los depósitos existenciales de los pallets. En desarrollo Alice recibe el arranque y Bob la
    tesorería.
47. **La prueba de posesión viaja como lista acotada**, no como matriz fija: polkadot.js no admite
    matrices de más de 2.048 elementos.
48. **Prueba de extremo a extremo** (`chain/e2e`): arranca el nodo, registra relevos con `mr-relay`, paga
    con vales, registra un nombre y espera el cierre de una época. Todo correcto el 26-12-2026.

49. **Nodo sin DNS y sin emojis.** litep2p, el motor de red por defecto, no arranca si `/etc/resolv.conf`
    no tiene servidores: en ese caso el nodo usa libp2p. Los emojis vienen escritos en las bibliotecas de
    Substrate; `chain/node/src/logging.rs` los quita al mostrar cada mensaje.

50. **La unidad mínima es el valenaru**, abreviado **val** (en minúsculas, como «sat»; plural, val):
    1 val = 0,00000001 MRMR. La cadena pasa de 9 a **8 decimales** (cambia 7.1 del whitepaper); el
    suministro máximo son 2.140.000.000.000.000 val. Precios y comisiones valen lo mismo en MRMR: el
    crédito de 1 MiB por salto cuesta 10.000 val. `mr_chain::Amount` lee y escribe cantidades en las dos
    unidades. La moneda de prueba usa la misma escala (tMRMR).
51. **Contacto de los relevos en la cadena** (cierra C12). `announce` publica dirección, época de clave y las
   claves de cebolla **enteras** (1.216 bytes), no un hash: pedírselas a un tercero revelaría por dónde va a
   pasar el circuito. Solo el titular publica, la época no retrocede y todo se borra con el relevo.
   Rotación de 24 h, con la clave anterior todavía aceptada.
52. **Pago por circuito.** Cada relevo da 32 celdas gratis, que alcanzan para construir el circuito y pagar;
   después cursa solo lo pagado y, si se acaba, lo cierra. El vale viaja en una celda más (`Pay`), cifrada
   para ese salto. Se paga por adelantado de a 1 crédito (819 celdas; 780 desde las celdas de 1.344 B de B96) y se renueva por debajo de 512.
   Cuentan las celdas de los dos sentidos. Lo pagado y no usado de un circuito se pierde.
53. **Quién paga qué.** Un encuentro tiene dos mitades y cada lado paga la suya: el sitio también gasta. Por eso
   hay un máximo de 64 visitantes a la vez. **Abierto:** alguien puede hacerle gastar a un sitio unos
   3 créditos por presentación falsa; hace falta una prueba de trabajo o un pago en la introducción.
54. **Ventana de descarga.** El sitio no deja más de 256 celdas sin confirmar: sin ese límite, los relevos del
   visitante cursarían más de lo que alcanzó a pagar y cortarían el circuito a mitad de una descarga.
55. **Cobrar cuesta.** Un `redeem` paga 102.708 val de comisión y cada crédito rinde 9.000 al relevo: por debajo
   de unos 12 créditos se pierde plata. Por defecto se cobra desde 256 créditos (comisión del 4,5 %), o desde
   16 si el cliente está cerrando el canal. La demostración cobra de a 1 para que se vea, con pérdida.
56. **Los enlaces caídos cierran circuitos.** Antes, un circuito que pasaba por un relevo apagado quedaba mudo:
   una visita con uno de seis relevos caído tardaba casi dos minutos; ahora, unos 16 s. Además el cliente
   evita durante 10 minutos los relevos que no contestaron.
57. **Un enlace se identifica por su `PeerId`, no por el directorio.** Con un directorio que cambia, el
   identificador de un vecino podía cambiar con circuitos abiertos y perderlos.
58. ~~**La semilla de época sale del génesis**~~ (resuelto en B89), así que era predecible: un atacante puede elegir identidades que
   caigan junto al descriptor de un sitio en una época futura. Hace falta aleatoriedad pública de la cadena
   (ya la da BABE; falta usarla) antes de una red abierta.
59. **Los pagos directos no son privados.** La cadena muestra qué cuenta abrió canales con qué relevos y cuándo.
   Junto con los tiempos, eso debilita el anonimato de quien visita. Solo sirve para pruebas; lo resuelven
   los créditos anónimos (D7.6).

60. **El comité produce los bloques** (`chain/pallet-mr-committee`). BABE reemplaza a Aura; GRANDPA sigue dando
   la finalidad. Un relevo elegido produce si registró **claves de bloque**, distintas de las suyas y de las de
   la cuenta, que se crean en su nodo y no salen de él. Sin `pallet-session`: ahí manda la cuenta del titular,
   y aquí una cuenta puede tener varios relevos.
61. **Sesiones de una hora** (un minuto en desarrollo). BABE anuncia el conjunto con una sesión de anticipación:
   un cambio tarda entre una y dos.
62. **Arranque y continuidad.** Producen autoridades fijas hasta que el comité reúne `min_committee` relevos con
   claves (20, provisional; 4 en desarrollo). Después no vuelven. Si más tarde faltan relevos, sigue el conjunto
   anterior: mejor un comité viejo que una cadena parada.
63. **Peso en BABE, un voto por miembro en GRANDPA.** El peso no tiene tope por fianza, así que con votos
   ponderados una sola fianza enorme podría pasar de un tercio y detener la finalidad. En BABE el peso decide
   solo los turnos sorteados (uno de cada cuatro); los demás se reparten por igual para que no falten bloques.
64. **La doble firma se castiga sola:** 20 % de la fianza y 30 épocas de suspensión, con la prueba que envía
   cualquier nodo productor que la vea. Las claves cambiadas se recuerdan mientras dure el plazo de retiro. Cada
   infracción se atribuye siempre a la misma época, así que no se castiga dos veces. **Consecuencia práctica:
   las mismas claves de bloque nunca deben estar en dos nodos a la vez.**
65. **Quien no produce se aparta, sin multa,** hasta la próxima elección: cuando le habrían tocado 15 bloques y no
   hizo ninguno. No se cuenta el tiempo en que estuvo detenida la cadena entera.
66. **Comisiones para el productor** (cierra C21): van al titular del relevo que hizo el bloque. Las de los bloques
   de las autoridades de arranque se queman.
67. **Bloques descartados.** Con varios productores puede haber dos bloques a la misma altura. El cliente reintenta
   las lecturas y, si un canal recién abierto cambia de número, quien paga y quien cobra lo corrigen.

68. **Mide el comité** (`mr-chain/src/audit.rs`, `mr-node/src/probe.rs`). Cada relevo del comité es auditor de la
   época y mide a todos los demás. Matiza 5.4: no se sortea un grupo aparte, porque un grupo chico es más fácil
   de capturar que el comité entero (con un tercio del comité en malas manos, un sorteo de 15 cae en minoría
   honesta casi 1 de cada 10 veces). El administrador ya no puede enviar mediciones.
69. **Cómo se mide.** Tres circuitos a la vez con el relevo **en el medio** y vecinos al azar; el último salto
   devuelve lo que recibe (`Echo`, celda nueva). Cada sonda usa otra identidad de enlace y paga como cualquiera.
   La velocidad se mide una vez por época y la disponibilidad, unas 24.
70. **Voto a sobre cerrado y mediana.** Compromisos hasta el 80 % de la época; después se abren las lecturas. No
   nombrar a un relevo cuenta como cero y nadie opina de sí mismo. Si no termina más de la mitad de los
   auditores, las puntuaciones quedan como estaban.
71. **Medir se paga con los bloques:** un miembro del comité que no abre sus lecturas pierde lo que le tocaba por
   los bloques de esa época. Sin emisión ni tesorería aparte (5.4 proponía financiarlo desde la tesorería).
72. **Arranque de la auditoría.** Miden las cuentas del génesis hasta el primer comité de `min_committee`
   relevos, y no vuelven.
73. **Diversidad = 1 / relevos alcanzables en la misma red** (/24 en IPv4, /32 en IPv6; las direcciones que no son IP
   forman un solo grupo). Es más simple que las coordenadas de latencia de 5.5, que quedan pendientes.
74. **Límites conocidos de la medición:**
   - Varios relevos con distintas redes pero una misma conexión se miden de a uno, y cada uno parece tenerla entera.
   - Con pagos directos, un relevo puede reconocer al auditor por la cuenta que abrió el canal y atenderlo mejor.
     Lo resuelven los créditos anónimos (D7.6).
   - Un auditor perezoso puede repetir las lecturas públicas de la época anterior. No cambia la mediana si los
     demás miden, pero cobra sin trabajar.
   - Quien controle más de la mitad del comité decide las mediciones, y con ellas el comité siguiente.
   - En redes chicas los auditores coinciden sobre un mismo relevo y lo ven más lento de lo que es.
   - Se miden como mucho 2048 relevos por época. Con 1000, cada auditor gasta unos 3,6 MRMR por día en sondas y
     tiene inmovilizados unos 102 en canales (recuperables). Estimación, no medida.
75. **Tope de velocidad por relevo** (`--max-speed`) y **reconexión** automática del programa si el nodo se reinicia.

76. **El navegador entra por un proxy HTTP** (`murimaru proxy`, `chain/client/src/proxy.rs`) en
   `127.0.0.1:4321`, como el de I2P. Lleva solo a `.muri`, `.maru` y direcciones `.muri32`; cualquier otra se
   rechaza en la máquina con una página que explica que la red **no tiene nodos de salida**. Tampoco tuneliza
   https: los sitios no lo usan y un certificado suyo no lo firmaría nadie. Las páginas salen con la política
   de contenido que ya usaba `visit`, así que no pueden pedir nada fuera del propio sitio, que delataría a
   quien las mira. Cada sitio va por su circuito y con otra identidad de enlace, y cierra el circuito tras 10
   minutos sin pedidos. Lo que **no** separa: los pagos salen de la misma cuenta, así que un relevo que cobra
   por dos sitios puede sospechar que es la misma persona (lo resuelven los créditos anónimos, D7.6).
77. **Panel** en `127.0.0.1:3210` (`chain/client/src/panel.rs`), al estilo de la consola de i2pd: estado de la
   red, relevos con lo que midió el comité, sitios visitados y canales de pago. Solo se mira; no hay nada que
   tocar. Para que una página de un sitio no pueda leer por ahí qué se visita, se exige que el `Host` sea el
   suyo y se rechaza todo pedido que venga de otra página (`Sec-Fetch-Site`, `Origin`, `Referer`).
78. **Las páginas del panel y del proxy, en inglés y en español**, como el sitio del proyecto: inglés por
   defecto y español con `?lang=es` (las direcciones del menú lo arrastran, así que se elige una vez) o con
   `--lang es` para todo el programa, que es el único modo de elegirlo en las páginas de error del proxy. No
   se mira `Accept-Language`: el idioma lo elige quien usa el programa, no su navegador. Las direcciones del
   panel son `/relays`, `/sites` y `/channels`, y siguen valiendo las de antes en español. Lo que el programa
   escribe en la terminal sigue siendo español.

79. **Cuentas poscuánticas** (`mr-account`, `chain/runtime/src/signature.rs`). Las transacciones ya no firman con
   sr25519: firman con Ed25519 y ML-DSA-44 a la vez, como los relevos (B39), y cada firma se exige por separado.
   La cuenta es SHA3-256 de las dos claves públicas, así que sigue midiendo 32 bytes y los pallets no cambian;
   cada transacción lleva las claves junto a la firma: esquema ‖ claves ‖ firmas, 3.829 bytes en una sola lista
   acotada. Una estructura con campos no sirve: Polkadot.js no lee arreglos fijos de más de 2.048 elementos, y
   con una estructura toma por firmadas las transacciones sin firma y deja de mostrar los bloques. El primer byte
   (esquema 0) deja lugar para otros esquemas. Verificar tarda 156 µs en nativo y 585 µs
   dentro de wasm (medido), y se cobran 600 µs más de peso fijo por transacción. Polkadot.js ya no puede firmar:
   firma `murimaru`, y la prueba `chain/e2e` firma con `@noble/post-quantum`. Las cuentas de desarrollo
   (`//Alice`) se derivan de su nombre y sus identificadores están fijos en el génesis; una prueba en Rust y la
   propia prueba en JavaScript comprueban que coinciden. Las semillas `0x…` de antes dan ahora otras cuentas.
   **Quedan clásicas:** ~~las claves con que el comité produce y finaliza bloques (BABE y GRANDPA)~~ (ML-DSA desde
   B87), ~~y las de los
   canales de pago (Ed25519)~~ (ML-DSA desde B88).
80. **Direcciones propias** en lugar de SS58: `T` + base32(cuenta ‖ checksum ‖ versión) en la red principal y
   `tT` en las de prueba (56 caracteres después del prefijo). La versión entra en el checksum, así que el
   cuerpo de una red con el prefijo de la otra no pasa; como el base32 no distingue mayúsculas, la red también se
   reconoce por el largo (57 o 58). `H` y `tH` quedan para Himemaru. La red sale del tipo de cadena que informa el
   nodo: solo una cadena «Live» es la principal. `murimaru send` acepta también SS58, por compatibilidad.
81. **Comisiones con la firma nueva:** una transferencia pasa a costar unas 0,0021 MRMR (antes, unas 0,0003),
   por el peso de verificar y los bytes de la firma. Los precios por unidad no cambiaron; están por revisar.

82. **Bloques de 6 segundos, decidido.** Venían de la plantilla de Substrate; se confirman. Con BABE la duración del
   bloque se fija en el génesis y no se puede cambiar después. Las épocas siguen siendo de un día (14.400 bloques).
83. **La testnet pública se reinicia cada 8 épocas** (8 días, 115.200 bloques), para que nadie la use de hosting
   gratis con una moneda que no vale nada. Por hacer, con la testnet pública:
   - Cada reinicio es una cadena nueva, numerada (testnet 1, 2…), con su propio génesis. La anterior deja de
     aceptar bloques al llegar a su altura final, y el nodo y `murimaru` pasan solos a la siguiente: todos calculan
     el mismo génesis nuevo sin coordinarse. No se vacía el estado dentro de la misma cadena, porque el comité que
     produce los bloques es parte de ese estado.
   - Los tMRMR salen de un grifo con tope por día.
   - El programa arranca en la red principal; la de prueba se pide a propósito y el panel la marca como tal.
   - Lo que también frena el abuso: en la testnet los relevos no cobran nada que valga, así que serán pocos, lentos
     y con poco anonimato.
84. **La reserva de Himemaru (etapa 3), hecha** con el motor de MatRiCT+ de `xian-matrict` (commit `ae0e2d3`),
   copiado en `mr-matrict/native` con sus licencias (MIT y 0BSD) y su procedencia en `NOTICE.md`. El envoltorio
   reproduce byte por byte la prueba de conformidad de Xian. Perfil fijo: 2 notas gastadas, 2 creadas, escondidas
   entre 50 pares (100 notas) que elige la billetera.
   - **Verifica el nodo, no el runtime:** el motor está en C y no se compila a wasm; el runtime llama a
     `himemaru-host` (`verify_spend`, `check_coin`, `valid_key`). La verificación es entera y determinista. Un nodo
     sin esas funciones no ejecuta el runtime (por eso `spec_version` 7).
   - **Tres registros** (`mr-himemaru`): depósito (montos a la vista, hasta 16 notas), pago (montos cifrados con
     ML-KEM-768 y ChaCha20-Poly1305) y retiro (la primera nota se abre y se paga a una cuenta). Un pago mide 97.124
     bytes.
   - **Número de serie = SHA3 de una clave ML-DSA-65 de un solo uso**, que firma el registro entero con el génesis
     y su lugar, como en Xian: nadie puede reusar una prueba ni cambiarle el destino a un retiro.
   - **Facturas en lugar de direcciones fijas:** `H…` / `tH…` con la clave de la nota y la clave ML-KEM; unas 7.600
     letras, sirven para un pago. Las claves de retículos no se derivan como las de curvas, así que una dirección
     corta y fija necesitará un servicio de facturas (por la red privada, más adelante).
   - **Las claves salen de la semilla de la cuenta**: con el archivo de cuenta se recupera todo; la billetera
     encuentra sus notas recorriendo la reserva y comparando claves.
   - **Torniquete:** la reserva cuenta lo que respaldan las notas (`Hidden`); un retiro mayor se rechaza. Si la
     criptografía fallara y alguien creara montos de la nada, igual no podría sacar más de lo que entró.
   - **La raíz puede pausar la reserva.** Himemaru queda solo para la testnet hasta una revisión independiente
     (Xian tampoco lo usa en su red principal: el muestreo optimizado no tiene prueba de anonimato).
   - **Comisión:** un pago o retiro cuesta unas 0,031 MRMR (B86).
85. **Límites conocidos de Himemaru**, por decidir:
   - Quien firma un pago o un retiro (y paga la comisión) se ve. Hace falta pagar la comisión desde la reserva.
     **Resuelto para los pagos a relevos** con las cargas (B91); para un pago a una factura hace falta que la
     prueba admita una comisión pública.
   - Un gasto usa siempre dos notas propias: quien recibió un solo pago no puede gastarlo hasta recibir otro o
     depositar. Y cada pago deja una nota menos (gasta dos, recibe una de vuelto). Para los relevos lo alivian
     las bolsas: un gasto alcanza para muchos canales, y cerrarlas devuelve una nota (B91).
   - **Los depósitos son públicos y dicen de qué cuenta vienen sus notas.** Si una billetera gasta juntas dos notas
     del mismo depósito, el par se nota entre los 50 pares al azar. La elección de los pares señuelo tiene que
     imitar los pares reales; está por diseñar junto con la revisión.

86. **Comisiones más bajas, con pesos medidos** (pedido: un pago privado en torno a 0,03 MRMR). Antes un pago
   costaba 0,043 MRMR: 0,0205 de cálculo declarado, 0,0101 de bytes y 0,0126 de «decodificar».
   - Pesos de Himemaru según lo medido en el nodo, con margen: verificar 12 ms (medido 10,4), firmas de un solo
     uso y hash del registro 3 ms, moneda 0,15 ms (medido 0,08), clave 0,02 ms (medido 0,002).
   - Decodificar se cobra a 30 ns por byte en lugar de los 124,5 genéricos de Substrate: copiar y hashear un
     byte dentro del runtime cuesta unos pocos ns. Los demás pesos de las extensiones siguen iguales.
   - Resultado medido en la cadena: pago o retiro 0,031 MRMR; depósito de 16 notas 0,025 (antes 0,059); de 2
     notas 0,0048 (antes 0,0094); transferencia pública 0,0017 (antes 0,0021). Precios por unidad sin cambio.
     Todo provisional hasta los benchmarks. `spec_version` 8.

87. **Consenso solo poscuántico** (pedido: reemplazo total en lugar de híbrido). Fuera BABE (sr25519) y GRANDPA
   (Ed25519):
   - **Clave de bloque ML-DSA-44** (`mr-block-key`) con los tipos de Substrate. El almacén de claves de Substrate no
     conoce ML-DSA ni cabe una clave de 1.312 bytes en el nombre de un archivo: el nodo lo envuelve y guarda esas
     claves en `keystore/ml-dsa/`, con el hash en el nombre. Dos funciones del nodo dejan que el runtime genere y
     firme (claves de sesión y su prueba de posesión). `//Alice` y demás se derivan sin frase, para que el génesis
     las calcule en wasm.
   - **Producción: Aura**, turnos de 6 s, con un orden que se baraja al empezar cada sesión. Se sabe de antemano a
     quién le toca (no hay VRF poscuántica madura), así que es más fácil atacar con DoS al próximo productor.
   - **Finalidad propia** (`pallet-mr-finality`, Casper FFG): punto de control cada 50 bloques (5 en desarrollo);
     los votos (origen justificado → destino) entran como transacciones sin cuenta; con más de dos tercios el
     destino queda justificado y, si es el siguiente, el origen queda firme. Un miembro, un voto. Firme a los 5–10
     minutos en lugar de segundos; mientras tanto vale la cadena más larga.
   - **Castigos con pruebas ML-DSA:** dos bloques en el mismo turno (`report_double_block`) y dos votos
     contradictorios, a la misma altura o envolventes (`report_equivocation`): 20 % de la fianza, como antes. El
     nodo los detecta y denuncia solo.
   - **Costo en espacio:** un sello ocupa 2,4 KB (unos 36 MB por día) y los votos, con el comité completo, unos
     80 MB por día más (dejan de entrar al llegar a dos tercios). Sin firmas agregables poscuánticas no hay forma
     de achicarlo; el intervalo de los puntos de control es el parámetro que lo regula.
   - Ya no hay aleatoriedad de BABE para la semilla de época (B58): queda pendiente una fuente sin VRF, por ejemplo
     un compromiso y revelación del comité.
   - `spec_version` 9, `transaction_version` 5. Lo único que queda clásico son los vales de los canales de pago.

88. **Vales de los canales de pago con ML-DSA-44** (antes Ed25519). La clave del canal es ML-DSA-44 sola (no
   híbrida: es de un solo uso por canal y relevo), derivada de la semilla de la billetera
   (`mr_account::ml_dsa44`). Un vale mide 2.436 bytes (canal, total y firma), así que viaja en **dos celdas `Pay`**
   con índice y cantidad (`mr_cell::pay_chunks`, hasta 4 trozos), y el relevo lo arma antes de comprobarlo. Por
   cada mebibyte se mandan 2,4 KB de vale: un 0,24 % más de tráfico. Cobrar un vale cuesta un poco más de cálculo
   (verificar ML-DSA en el runtime, unos 0,6 ms). `spec_version` 10, `transaction_version` 6.
   **Con esto no queda nada clásico en Murimaru** salvo los híbridos a propósito (cuentas e identidad de los
   relevos, que firman también con Ed25519, y el intercambio de claves de los circuitos, que combina X25519).

89. **Semilla de época por compromiso y revelación del comité** (`pallet-mr-beacon`), en lugar de la del génesis
   (B58) y de la VRF de BABE, que ya no existe (B87). Cada época, los miembros del comité se comprometen en la
   primera mitad (hash de un secreto, firmado con la clave de bloque ML-DSA) y revelan en la segunda. Al empezar
   la época `E`, la semilla de `E + 1` es el hash de la de `E` con los secretos revelados en `E − 1`: se conoce
   un día antes de usarse, como en Tor, para que los sitios publiquen a tiempo. El secreto es el hash de una
   firma ML-DSA determinista sobre la época, así que el nodo lo recalcula sin guardarlo. El cliente lee las
   semillas de la cadena para ubicar los descriptores; sin cadena (binarios de prueba) sigue la del génesis.
   **Límite conocido:** quien no revela elige entre dos semillas posibles (con `k` miembros de acuerdo, entre
   `2^k`), como en RANDAO. Sacarse ese sesgo de encima necesita una VRF o un secreto compartido entre el
   comité. `spec_version` 11.

90. **Comprometerse y no revelar la semilla cuesta recompensa, no fianza** (pedido). Casi siempre es un nodo que
   se reinició o perdió la conexión, así que la fianza no se toca. Al fijar la semilla se ve quién se comprometió
   y calló: ese relevo pierde su recompensa de productor de la época en curso (`Forfeited` en
   `pallet-mr-bandwidth`, como quien no mide) y queda fuera del próximo comité (`Benched`, como quien no
   produce). No comprometerse no da ventaja y no cuesta nada. Las autoridades de arranque no tienen relevo y no
   pierden nada. El nodo revela apenas empieza la segunda mitad y reintenta cada 10 bloques. El sesgo sigue
   siendo posible, pero ahora cuesta un día de recompensa cada vez y queda a la vista. `spec_version` 12.

91. **A los relevos se les paga desde Himemaru por defecto** (pedido). Desde la cuenta de Terumaru solo si se
   pide (`--pay-from terumaru`). Sin saldo privado no se cae a la cuenta: se avisa y no se paga.
   - **Bolsas** (`pallet-mr-bandwidth`). Un gasto de Himemaru de un tipo nuevo, la **carga** (`mr-himemaru`,
     tipo 4, mismo largo que un retiro), abre su primera nota a favor de una huella de 32 bytes
     (`purse_binding`: clave de la bolsa, clave de devolución, créditos) en vez de una cuenta. La cadena crea una
     bolsa con esos créditos, manejada por una clave ML-DSA-44 propia. Con la bolsa se abren canales (hasta 8
     por pedido), se recargan y se pide su cierre, con pedidos firmados por esa clave y numerados.
   - **Nadie firma con una cuenta.** Cargas y pedidos van sin firmar (`ValidateUnsigned`). La comisión de la carga
     (0,031 MRMR, lo mismo que un pago privado firmado) sale del mismo gasto y va a quien produce el bloque.
     Cada pedido quema 2 créditos, y 2 más por canal que abre: frena el abuso sin cuenta que pague.
   - **Esto resuelve la comisión y la nota única de B85 para los pagos a relevos.** Un solo gasto (dos notas)
     carga créditos para muchos canales y recargas; la billetera carga 16.384 créditos (1,6384 MRMR) por vez.
   - **Devolución sin estar conectado.** Lo que sobra de un canal vuelve a su bolsa al cerrarse. Al cerrar la
     bolsa, lo que tiene vuelve a Himemaru en una nota nueva con una clave propia que se apartó al abrirla
     (nadie más puede usarla). La cadena acuña la moneda con una apertura que publica (función del nodo
     `himemaru::mint`, determinista); el monto ya era público.
   - **Lo que se ve.** Que una bolsa paga a ciertos relevos y cuánto, y que sus canales son de la misma persona.
     No de quién es. La billetera usa una clave nueva en cada bolsa. Una bolsa por circuito lo ataría menos,
     pero cada carga pesa unos 100 kB y una prueba de 10 ms.
   - **Por defecto también para sitios y auditores.** Un sitio que paga desde su cuenta liga a su dueño con los
     relevos de su servicio oculto. Un auditor que paga las sondas desde su cuenta las delata: el relevo medido
     podría reconocerlas y portarse mejor solo con ellas. En las demos, los relevos y el proxy pagan desde la cuenta
     de forma explícita.
   - **El pool verifica la prueba de cada carga** (10 ms): sin cuenta, es la única forma de no dejar entrar cargas
     falsas. Un pedido a la bolsa cuesta una verificación ML-DSA-44 (0,8 ms). `spec_version` 13,
     `transaction_version` 7.

92. **Lo que no se reparte de la emisión se suma a la demanda de la época siguiente** (pedido; cierra C-20).
   Solo se cobra con tráfico pagado, limitado por lo que quema cada relevo; lo que tampoco se cobre pasa a la
   otra. La emisión total sigue sin superar la programada, y el tope por quema sigue impidiendo cobrar con
   tráfico propio. Productores y sondas cobran lo mismo que sin arrastre (`tests/economy.rs`). Primero se probó
   repartirlo como la emisión entera; se descartó porque con poca demanda terminaba sobre todo en productores
   y sondas. Con poca demanda, el arrastre crece y espera a la demanda real. `spec_version` 14.

93. **Arranque de 214 épocas** (pedido; cierra C-15): unos siete meses, por los 21,4 millones. Antes 730 (B29).
   Con menos arranque sale menos emisión por sondas y la red depende antes de la demanda real.

94. **Decididas, por hacer:**
   - **Claves de visualización de Himemaru: opcionales.** Para mostrar los pagos propios sin poder gastarlos.
   - **MatRiCT+:** se pedirá permiso a Monash University. Si lo niegan, se cambia el motor de Himemaru.
   - **Handshake de circuito: queda híbrido (cierra C-13).** Se pensó en solo ML-KEM y se volvió atrás: el
     híbrido aguanta mientras cualquiera de las dos partes siga en pie, y solo post-cuántico ahorraría unos 32
     bytes. Es lo que recomiendan ANSSI y BSI.
   - **Contra el tagging, las dos defensas (cierra C-14):** cifrado de bloque ancho de cada celda y una cadena de
     MAC por salto.
   - **Enlace entre nodos con X25519MLKEM768 (cierra C-17).** Híbrido, como el handshake de circuito.
   - Parámetros del almacén (C-11): se fijan más adelante. Valores de `params.rs` (C-19): quedan así por ahora.

95. **Prefijo de red 214 en el registro SS58** (pedido; cierra C-22). Es como polkadot.js y las herramientas de
   Substrate escriben las cuentas; las direcciones de Murimaru siguen siendo T/tT y H/tH. El 214 estaba libre en
   `ss58-registry` 1.51.0. Falta pedirlo en el registro de Parity antes de mainnet.

96. **Contra el tagging: bloque ancho y cadena de MAC por salto, juntos** (pedido; hace lo decidido en B94). Es
   el esquema de Sphinx, con una etiqueta por salto también sobre el contenido.
   - **Bloque ancho.** El contenido de cada celda se cifra por salto con LIONESS (Anderson y Biham), con BLAKE3
     como flujo y como hash. Un bit cambiado vuelve aleatorio todo lo que ve el salto siguiente: un cómplice no
     puede deshacer la marca ni reconocerla.
   - **Cadena de MAC.** La celda lleva 4 casillas de etiqueta de 16 bytes. Hacia adelante, cada salto descifra
     sus casillas, comprueba la primera (su etiqueta, que cubre el contenido y las casillas que siguen), corre las
     demás y pone un relleno propio al final; el cliente arma las casillas conociendo esos rellenos. Cada
     etiqueta depende de la anterior de la misma capa: una celda tocada, repetida o fuera de orden la detecta el
     siguiente salto honesto, que cierra el circuito hacia los dos lados, y ninguna celda posterior vuelve a
     valer. Hacia atrás, cada salto pone su etiqueta primera y la comprueba quien originó el circuito.
   - **Casillas permutadas por salto** (Feistel de 8 rondas con posición y contador como ajuste): una casilla
     marcada sale aleatoria después de un salto honesto. Detrás de su etiqueta, el destino solo ve azar y
     rellenos: no sabe cuántos saltos hubo.
   - **La etiqueta del destino cubre solo el contenido.** Después de un empalme las casillas de cola se pierden,
     y detrás del destino no hay nadie. Un byte distingue los dos tipos de etiqueta.
   - **Celdas de 1344 bytes** (antes 1280): las casillas ocupan 64 y una introducción (1236) tiene que caber.
     Carga útil 1262 bytes. Una celda atraviesa como mucho 4 capas, así que un circuito tiene como mucho 3 saltos
     más la capa extremo a extremo. Protocolo de red `/murimaru/cell/2`.
   - Lo que queda, como en toda red de este tipo: un relevo puede cortar o retrasar un circuito y otro notarlo.
   - `reference/circuit_ref.py` y `rendezvous_ref.py` lo implementan por separado, en Python.

97. **Enlace entre vecinos: TLS 1.3 con X25519MLKEM768** (pedido; hace lo decidido en B94, cierra C-17). Antes era
   Noise con X25519, clásico.
   - `mr-net/src/tls` es una copia de `libp2p-tls` 0.6.2 (MIT) con un cambio: el proveedor de rustls ofrece y
     acepta solo X25519MLKEM768. `libp2p-tls` arma su configuración por dentro con los grupos clásicos de ring
     y no deja cambiarlos; el proveedor `aws-lc-rs` de rustls sí trae el grupo, pero obliga a compilar C.
   - El grupo (`tls/kx.rs`) está en Rust puro, con `ml-kem` y `x25519-dalek`, las mismas bibliotecas del
     handshake de los circuitos. Sigue `draft-ietf-tls-ecdhe-mlkem` (código 0x11EC): el cliente manda la clave
     ML-KEM y luego la X25519, el servidor el texto cifrado y luego su X25519, y el secreto es ML-KEM ‖ X25519.
     Una prueba (ignorada por defecto, porque necesita OpenSSL 3.5) comprueba que se entiende con OpenSSL en
     los dos sentidos.
   - Protocolo `/murimaru/tls-mlkem/1.0.0`. Un par que solo ofrece grupos clásicos no consigue enlace.
   - Lo que protege es la confidencialidad del enlace (identificador de circuito, dirección): lo que se grabe
     hoy no se podrá leer con una computadora cuántica. La autenticación sigue siendo Ed25519 (el `PeerId`),
     que solo tiene que resistir mientras dura la conexión.
   - **Fuera de esto queda la red de la blockchain** (el nodo de Substrate), que sigue con su Noise clásico.
     Lleva bloques y transacciones, que son públicos.

98. **Regla: ninguna clave pública clásica sola** (pedido). Todo intercambio de claves y toda firma es híbrido o
   poscuántico puro. Lo simétrico (BLAKE3, ChaCha20, AES) queda como está: una computadora cuántica solo le
   quita la mitad de los bits. Por esta regla se descartó exigir `wss://` para llegar a un nodo (TLS clásico),
   y quedan por arreglar:
   - ~~**Autenticación del enlace entre nodos**: hoy solo Ed25519 (el `PeerId`)~~ **hecha** (B100): también
     firma ML-DSA-44.
   - ~~**La red propia de la blockchain**: el Noise clásico del nodo de Substrate (B97)~~ **hecha** (B101): solo
     hizo falta parchear el Noise de `litep2p`, no `sc-network`.
   - **El acceso del programa al nodo por `ws://`**, sin cifrar: se resuelve con el acceso por la red de Murimaru
     (B99).

99. **Llegar a la cadena por la red de Murimaru, en dos pasos** (pedido, opción A). `--node` acepta la dirección
   `.muri32` de un sitio que publica el acceso a un nodo (`murimaru service --node-rpc yes`). Para pagarles a los
   relevos hay que llegar a la cadena, y para llegar a la cadena hay que pagar: se midió que los 32 créditos
   gratis de un circuito (~40 kB) no alcanzan ni para leer los metadatos (~130 kB) ni para mandar la
   transacción que carga una bolsa (~200 kB). Por eso:
   1. **Puerta de arranque.** Un relevo de la lista fija `--bootstrap` (líneas `relay ...`, que el relevo imprime
      al arrancar con `murimaru relay --gateway yes`) deja pasar hacia su nodo por un circuito de un salto, sin
      cobrar pero con tope: 10 000 celdas por circuito (~13 MB, `FREE_GATE_CELLS`) y 64 circuitos a la vez.
      Celdas `Gate` (comando 21). Por ahí se leen los relevos y las semillas de época y se carga una **bolsa de
      acceso** desde Himemaru.
   2. **Sitio del nodo.** La bolsa de acceso paga los circuitos hacia el sitio del nodo. Todo lo demás, también
      cargar la bolsa con que se navega, va por ahí. El relevo de la puerta ve la IP y la bolsa de acceso; el
      nodo no ve ninguna de las dos.
   - Las dos bolsas usan claves y canales distintos (contexto «(acceso)»): la cadena no puede ligarlas.
   - El caño: el programa habla con un puerto local `127.0.0.1` y los bytes van como mensajes `Pipe` del
     protocolo de sitios, con la misma ventana que las páginas. Si el circuito se corta, se arma otro solo.
   - Enlaces con X25519MLKEM768 y handshake híbrido en los dos pasos: se cumple B98.
   - **Hace falta saldo privado** para la bolsa de acceso. Quien todavía no tiene notas tiene que cargarlas por
     otro lado la primera vez.
   - Más adelante: listas de relevos de arranque verificadas (pruebas de cliente ligero con la finalidad
     ML-DSA) en lugar de solo la lista fija.

100. **El enlace entre vecinos se autentica también con ML-DSA-44** (cierra el primer pendiente de B98). Antes
   cada lado solo probaba su `PeerId`, que es Ed25519: con una computadora cuántica se podía falsificar y
   hacerse pasar por un relevo. Ahora, terminado el handshake TLS, cada lado manda su clave ML-DSA-44 y una
   firma sobre 32 bytes exportados de esa sesión (`EXPORTER-murimaru-link-v1`), con su papel (quien llama o
   quien atiende) dentro de lo firmado: la firma no sirve en otra conexión ni devuelta al revés.
   - No hace falta registrar nada nuevo: la clave Ed25519 del certificado y la ML-DSA forman el `relay_id`
     (`mr-id`), que la cadena ya registró con las dos firmas. Si el otro es un relevo del directorio, tiene que
     dar justo ese `relay_id`; si no, el enlace se corta.
   - Un vecino que no está en el directorio (un cliente, que no tiene identidad que probar) también manda su
     prueba, pero no se la compara con nada.
   - Cuesta una firma ML-DSA-44 por conexión y unos 3,7 kB de ida y otros tantos de vuelta.
   - Para hacerse pasar por un relevo ahora hay que romper Ed25519 **y** ML-DSA-44, como en el registro.

101. **La red de la blockchain también es híbrida** (pedido; cierra B98). El nodo usa solo `litep2p`, con un
   parche al final de su Noise XX (`chain/patches/litep2p-0.18.0.patch`, módulo `crypto/noise/pq.rs`):
   - **Secreto.** Terminado el Noise, y dentro de su canal cifrado, quien llama manda una clave ML-KEM-768
     nueva, quien atiende encapsula, y las dos direcciones pasan a claves derivadas de ese secreto y de
     T = SHA-256(dominio ‖ hash del handshake ‖ ek ‖ ct). Como ek y ct viajan cifrados con las claves de
     X25519, para leer el tráfico hay que romper X25519 y además ML-KEM-768.
   - **Identidad.** Cada lado firma T con una clave ML-DSA-44 que sale de la semilla de su clave de nodo
     Ed25519 (igual que los relevos, `mr-id`). Las dos claves forman el **identificador híbrido del nodo**,
     que el nodo muestra al arrancar («Hybrid node identifier»).
   - **Qué identificador se acepta** (`node/src/pq_peers.rs`): los bootnodes van en el chain spec con el suyo
     (propiedad `pqBootnodes`, `{ "<PeerId>": "<hex>" }`) y tiene que coincidir. A los demás se los anota la
     primera vez en `pq-peers.txt` (carpeta `network` del nodo) y si vuelven con otro, se los corta, como
     `known_hosts` de SSH. El hueco es el primer contacto con un nodo que no es bootnode: lo peor que puede
     hacer un impostor es aislarte, porque los bloques y la finalidad ya van firmados con ML-DSA.
   - **Protocolo** `/murimaru/noise-mlkem/1` en lugar de `/noise`: un nodo sin el parche no negocia.
   - **Fuera:** el motor de red libp2p (clásico) ya no se puede elegir, y WebRTC tampoco (su DTLS es
     clásico). De paso, litep2p arranca aunque el sistema no tenga DNS configurado: era lo que obligaba a
     caer en libp2p.
   - **Costo:** un intercambio ML-KEM y dos firmas ML-DSA-44 por conexión; unos 9 kB más de handshake.
   - **Cómo se arma.** El repositorio no lleva la copia de litep2p, solo el parche. `scripts/patches.sh`
     toma el original exacto de crates.io (del caché de cargo o bajándolo), comprueba su SHA-256, aplica el
     parche y lo deja en `chain/vendor/`, al que apunta `[patch.crates-io]`. Hay que correrlo una vez antes de
     compilar la cadena (las demos lo hacen solas). Si algún día se sube de versión de litep2p, el parche se
     rehace para la nueva.

102. **TesutonettoWAN (tMRMR1), la primera testnet pública** (pedido). La siguiente, estable, será
   TesutonettoTSUU (tMRMR2). Se cumple B83 así:
   - **Rondas por reloj.** Cada ronda de 8 días es una cadena nueva. Su génesis lleva el número de ronda y la
     hora de fin (`pallet-mr-network`), así que cada ronda tiene su propio hash de génesis. Desde esa hora
     ningún bloque es válido y la cadena se detiene. El nodo calcula por el reloj qué ronda corre
     (`node/src/test_network.rs`), arma su génesis y, 30 s después del fin, se reinicia solo en la siguiente.
     Todos calculan la misma génesis sin coordinarse. `murimaru` en modo largo (relevo, sitio, proxy, grifo)
     nota el cambio de génesis y también se reinicia solo. El estado del programa ya se guardaba aparte por
     génesis.
   - **Un solo runtime para todo.** El tipo de red (principal, prueba, desarrollo) va en la génesis y de ahí
     salen los parámetros: se quitó `fast-epochs`. Desarrollo: épocas de 50 bloques, comité desde 4. Prueba:
     épocas de un día, comité desde 5 relevos, fianza de 15 tMRMR1, y la asignación de arranque va al admin
     (la clave Sudo), que alimenta el grifo. El programa lee el tipo de red de la cadena: antes una cadena
     «Live» se tomaba por la red principal.
   - **Una sola autoridad al principio:** la VPS del proyecto produce, vota y mide hasta que haya comité. Su
     clave de bloque ML-DSA-44 sale de `murimaru-node block-key --keystore-path …`. El operador usa siempre
     la misma `--keystore-path` y la misma `--node-key-file`, porque cada ronda tiene su carpeta de cadena y
     el PeerId y el identificador híbrido del bootnode no pueden cambiar.
   - **La plantilla** (`chain/node/tesutonetto-wan.json`) va dentro del nodo: nombre, ticker, inicio de la
     ronda 1, autoridad, admin, auditor y bootnodes con su identificador. Mientras tenga marcadores «FILL», el
     nodo se niega a arrancar `--chain tesutonetto-wan`. Para probar otra: `--chain tesutonetto-wan=<archivo>`
     (admite `round_minutes` para ver el cambio de ronda en local).
   - **Grifo:** `murimaru faucet`. Una página con un campo: 20 tMRMR1 por dirección por día y hasta 3 pedidos
     por IP por día (en memoria). Solo corre en una red de prueba.
   - **Guía para voluntarios**, en inglés: `docs/tesutonetto-wan.md`.
   - **Lo incómodo de reiniciar:** en cada ronda los saldos vuelven a cero, así que los voluntarios tienen que
     volver a pedir al grifo para la fianza del relevo. TesutonettoTSUU no se reiniciará.

103. **El código, en inglés** (pedido). Para que lo puedan leer y revisar voluntarios de cualquier lado:
   - **Nombres, comentarios y documentación del código**, en todos los crates, los pallets, el runtime, el
     nodo, `murimaru`, el e2e, las demos y las referencias en Python. «Bolsa» es *purse* en todo el código
     (llamadas `open_purse` y `fund_purse`, almacén `Purses`); la billetera de Himemaru del cliente pasó a
     llamarse `PrivateWallet`. Las claves de prueba de los tests usan nombres en inglés (`//One`, `//Two`…).
   - **Mensajes de los programas:** inglés por defecto; `murimaru --lang es` (o `MURIMARU_LANG=es`) los da en
     español, igual que las páginas del panel y del proxy. Las bibliotecas y el nodo, solo en inglés.
   - **Archivos** con nombre en inglés: en la carpeta de datos, `account`, `bootstrap`, `channels.seed`,
     `relay.seed`, `service.seed`, `invoice-N.txt`, `in-use`; la carpeta por defecto es `./murimaru-data`;
     el nodo anota a sus vecinos en `pq-peers.txt`; el script de parches es `scripts/patches.sh` y los parches
     van en `chain/patches/`. Como nada está lanzado, no se migra nada: una carpeta de datos vieja se renombra
     a mano (`cuenta` → `account`) o se crea de nuevo.
   - **Etiquetas de derivación** de claves (bolsa, canal, LIONESS, relleno de casillas) cambiaron al inglés
     junto con el resto: las claves que salen de una semilla ya no son las de antes.
   - Quedaban en español este archivo y el README; después pasaron a estar en los dos idiomas (B105).

104. **Repaso antes de TesutonettoWAN: memoria y recursos que crecían sin límite** (pedido, vista rápida).
   - **Almacén de descriptores del relevo:** al llenarse (4096 posiciones) rechazaba todo lo nuevo para siempre,
     porque las posiciones viejas nunca se borraban. Ahora descarta la más vieja.
   - **Datos que terminan en un relevo** (`exits`): nadie los leía en `murimaru relay` y la cola no tenía tope;
     cualquiera podía llenarle la memoria. Cola de 256, lo que no entra se tira.
   - **Puerta de arranque:** al cerrarse un circuito, la conexión al nodo quedaba medio abierta y su tarea
     seguía viva; ahora se corta del todo. **Caño al nodo** (`--node-rpc`): una visita que deja de confirmar ya
     no hace crecer la cola de respuestas (tope de 4096, después se corta el caño).
   - **Grifo:** borra cada 10 minutos lo de más de un día; toma de `X-Forwarded-For` la última dirección (la que
     pone el proxy propio; la primera la elige el cliente y servía para saltar el límite por IP); en IPv6 cuenta
     por /64.
   - **Servidores HTTP locales** (proxy, panel, visita, grifo, caño): un `accept` fallido (por ejemplo, sin
     descriptores libres) cerraba el proxy y el panel sin aviso, o dejaba el grifo girando al 100 %; ahora se
     espera y se sigue. La cabecera tiene que llegar entera en 30 s (antes, 30 s por lectura).
   - **Nodo:** el registro de vecinos (`pq-peers.txt`) anota hasta 20 000; quien se conecta con claves nuevas
     cada vez ya no lo hace crecer sin fin.

105. **Documentación en los dos idiomas y whitepaper 1.0** (pedido). `README.md` y `DECISIONS.md` en inglés,
   `README_es.md` y `DECISIONS_es.md` en español, con la misma numeración de entradas. `DECISIONES.md` deja
   de existir. El whitepaper 1.0 (`docs/murimaru-whitepaper-v1.0.md`, en inglés) reemplaza a la v0.4 y a la
   v0.5, que no se conservó: describe lo que hace el código, con cada número tomado de `params.rs`, del
   runtime o de este registro, y deja a la vista los límites conocidos y lo que falta.

106. **`murimaru` sin configuración** (pedido). Ver un saldo en TesutonettoWAN pedía un túnel SSH y pelear con el
   filtro de `Host` del nodo. Ahora:
   - **Carpeta de datos `~/.murimaru` por defecto** (o `MURIMARU_DATA`; `--data` sigue mandando).
   - **Sin `--node`**, el programa usa el nodo de esta máquina si su puerto contesta. Si no, va a la red que
     conoce por nombre (`--network`, TesutonettoWAN por defecto mientras no haya red principal) por la **puerta
     de arranque** de uno de sus relevos: solo el primer paso de B99, enlaces X25519MLKEM768 y handshake híbrido.
     El relevo de la puerta ve la IP y lo que se pide; para más privacidad sigue estando el segundo paso (el
     sitio del nodo) con `--node <dirección>.muri32`.
   - **De dónde salen las claves de la puerta.** El circuito de un salto necesita la dirección y las claves
     cebolla del relevo, que rotan cada día. El grifo de la red las sirve en `/relays.txt`, leídas de la cadena,
     por el HTTPS de Cloudflare. Ese TLS es clásico, pero de la lista no se confía en nada: el programa solo usa
     relevos fijados en su código por `relay_id` (`chain/client/src/networks.rs`), y el enlace prueba qué relevo
     está del otro lado (B100). Una lista falsa puede hacer fallar la conexión, nunca mandarla a otro lado. B98 se
     cumple.
   - **La puerta y el sitio del nodo ponen el `Host`** del primer pedido igual al del nodo: un nodo que no está en
     modo desarrollo rechaza cualquier otro, y el cliente escribió el de su puerto local.
   - **El grifo recarga cuentas en cada ronda** (`--fund tT…=100 MRMR`), para que el relevo de la puerta del
     propio servidor pueda volver a registrarse cuando los saldos empiezan de cero.
   - **Los montos muestran el nombre de la moneda de la cadena** (`tMRMR1` en TesutonettoWAN, de `tokenSymbol`), y
     `--amount` lo acepta.
   - Solo cambió el cliente: ni el runtime ni el génesis.

107. **Explorador de bloques** (pedido). `murimaru explorer` sirve páginas que cualquiera puede leer, en inglés o
   en español (`?lang=es`), con el aspecto del panel:
   - **Bloques**: los últimos veinte y, de cada bloque, su hora, si ya es firme, sus transacciones (quién firmó
     cada una como dirección `tT…`, si pasó, sus campos) y sus eventos. Las cuentas, los montos con el nombre de
     la moneda de la cadena y los hashes de bloque se muestran como tales y enlazan adonde corresponde.
   - **Cuentas**: saldo, lo retenido, transacciones enviadas, relevos y nombres que tiene. Los pagos hechos desde
     Himemaru no aparecen: no dicen quién paga ni cuánto, y la página lo avisa.
   - **Relevos**: fianza, titular, lo que midió el comité en la última época y si cada uno está en el comité,
     activo, sin contacto publicado o suspendido. **Nombres**: a qué apunta cada uno, titular y vencimiento. Una
     caja de búsqueda acepta número o hash de bloque, dirección o nombre.
   - **Solo lee**: GET y HEAD, ningún formulario que cambie algo, nada firmado. Todo lo que muestra ya es público
     en la cadena, así que se puede publicar detrás de un proxy HTTPS común (en TesutonettoWAN,
     `explorer.murimaru.xyz` por Cloudflare, igual que el grifo). El RPC del nodo sigue cerrado: el explorador lo
     lee desde la misma máquina.
   - Sigue las rondas de la red de prueba como el grifo (B102) y guarda en memoria los resúmenes de bloque (2.000
     como mucho). Solo cambió el cliente.

108. **Cualquier puerta abierta, de una lista firmada, contrastada con las demás** (pedido: crecer como Tor). B106
   fijaba las puertas por `relay_id`, así que cada puerta nueva pedía otra compilación. Tomar todos los relevos de
   `relays.txt` no alcanzaba: una puerta es también el nodo que contesta, así que una deshonesta podría mostrar
   saldos falsos o tirar transacciones, y registrar un relevo en la red de prueba no cuesta nada. Ahora:
   - **El grifo prueba** cada relevo registrado cada 10 minutos, como lo haría un cliente: circuito de un salto,
     el nodo detrás, el mismo génesis. Sirve los que abrieron en los últimos 35 minutos en **`/gates.txt`**, con
     la cadena, la fecha y las líneas de directorio, **firmado con su cuenta** (Ed25519 y ML-DSA-44, con etiqueta
     de dominio). `murimaru` fija solo esa cuenta (`gates_signer` en `networks.rs`, la auditora del génesis) y
     rechaza una lista firmada por otro, alterada, de más de 36 horas o de otra cadena. Es la autoridad de
     directorio de Tor, con una sola autoridad: quien controla el servidor del grifo ya controlaba la única
     puerta.
   - **El cliente pregunta a varias puertas a la vez** (prueba hasta 6, compara 3) y comprueba que coinciden en
     el génesis y en el bloque de la altura que todas consideran firme. Si no, se detiene y lo dice. Para
     engañar, todas las puertas consultadas tendrían que mentir igual.
   - Si no se consigue la lista firmada, siguen valiendo las puertas fijadas de B106: los clientes viejos y un
     grifo caído no dejan a nadie afuera. `MURIMARU_GATES` sigue forzando puertas dadas; `MURIMARU_GATES_URL` y
     `MURIMARU_GATES_SIGNER` sirven para probar una red propia.
   - Pendiente: un cliente ligero que verifique él mismo las firmas ML-DSA de finalidad del comité (B99), para
     que alcance una sola puerta y ninguna pueda mentir sobre la cadena.
   - **Arreglado el 2 de enero:** cada prueba dejaba su circuito abierto (el puerto local que lleva a la puerta
     nunca se cerraba), así que tras unas 64 pruebas la puerta del VPS se llenó y a todo cliente le contestaba
     cerrando. Ahora la conexión es dueña de su puerto local y lo cierra al terminar, y además una puerta cierra
     cualquier circuito que pase 30 minutos sin traer nada, así que ningún cliente puede llenarla desapareciendo
     sin avisar.
   - Solo cambiaron el cliente y el grifo.

109. **Una billetera en una ventana** (pedido: billetera gráfica; GTK, no Qt; primero Linux). `murimaru wallet`,
   o el mismo programa arrancado como `murimaru-wallet`, abre una ventana GTK 4 con tres pestañas:
   - **Cuenta**: saldo, lo retenido, la dirección con botón para copiarla y envíos, con confirmación y el aviso
     de que los pagos desde la cuenta son públicos.
   - **Himemaru**: saldo privado y notas, el tamaño de la reserva (en rojo, con lo que significa, mientras tenga
     menos de las 100 notas entre las que se esconde un pago), depósitos partidos en notas, facturas nuevas
     (copiar o guardar como archivo), pagos privados (pegar la factura o abrir su archivo) y retiros a cualquier
     cuenta.
   - **Nombres**: los nombres de la cuenta, adónde apuntan y hasta cuándo; registrar con el precio a la vista
     antes de confirmar, y el avance del compromiso y el registro mientras pasa.
   - Es el mismo código que las órdenes, dentro del mismo programa, no otro programa que lee su salida: llega a
     la cadena igual (nodo local o las puertas firmadas, B106 y B108) y usa la misma carpeta de datos, cuenta y
     billetera privada. Mientras está abierta, tiene el candado de la billetera privada. En inglés o en
     español, según `--lang`, `MURIMARU_LANG` o el idioma del escritorio. Oscura, sin logos.
   - **Por qué GTK y una característica de compilación**: los binarios de servidor siguen estáticos y sin
     bibliotecas gráficas. La ventana se compila con `--features gtk` en el propio Linux (`scripts/compile.sh
     wallet`), así que usa el GTK de ese sistema; el Release lleva una para distribuciones con glibc reciente.
     Windows y macOS, más adelante.
   - Solo cambió el cliente.

## C. Decisiones abiertas (numeración del whitepaper, sección 14)

- 11. Parámetros del almacén: réplicas, duración de época, validez máxima, **coste de publicación**.
- 12. ~~Publicación y rotación de claves de cebolla~~ **resuelto** (B51).
- 13. ~~Handshake~~ **decidido**: queda híbrido (B94).
- 14. ~~Tagging~~ **resuelto**: cifrado de bloque ancho y cadena de MAC por salto (B96).
- 15. ~~Duración del arranque~~ **resuelto**: 214 épocas (B93).
- 16. (nueva) ¿Mover `DIR_BLOB_LEN` a un único sitio? Hoy está en `mr-cell` y en `mr-desc`; una prueba
  en `mr-hs` comprueba que coinciden.
- 17. ~~Enlace post-cuántico~~ **resuelto**: TLS 1.3 con X25519MLKEM768 (B97).
- 18. ~~Ligar identidad de relevo y `PeerId`~~ **resuelto** (B39).
- 19. **Valores iniciales de `mr-chain/src/params.rs`** (aceptados como punto de partida, a calibrar en
  testnet): fianza mínima 150 MRMR (≈ 0,0007 % del suministro, como la v0.4), retiro 21 épocas,
  penalizaciones 20 / 50 / 1 %, productores 20 % de la emisión, quema 10 %, límite 0,9, arranque 730
  épocas, crédito de 1 MiB por salto = 0,0001 MRMR, nombres de 5 a 500 MRMR al año. Las cantidades son
  proporcionales al suministro (WP 7.1).
- 21. ~~Comisiones de transacción~~ **resuelto** (B66). Los importes son provisionales.
- 22. ~~Prefijo de direcciones de cuenta~~ **resuelto**: 214 (B95).
- 20. ~~Destino de la reserva~~ **resuelto**: se suma a la época siguiente (B92).

## D. Pendiente de código (en orden previsto)

1. Capa de red con `libp2p`: **hecha y verificada** (transporte `mr-net`, runtime `mr-node`, flujo de
   servicio oculto sobre localhost). Binarios y formato de directorio escritos (por verificar).
2. Selección de relevos y guardias; directorio de relevos desde un origen simulado de la cadena.
3. ~~Rotación de claves de cebolla y borrado de claves~~ **hecho y verificado** (B34).
4. Relleno aleatorio de celdas, tráfico de cobertura, tamaño y temporización.
5. Créditos de publicación y tope por cliente (invierte la prueba del punto B3).
6. ~~Mitigación de *tagging*~~ **hecha** (B96).
7. ~~Lógica de la cadena y modelo económico~~ **hecho** (`mr-chain`). Pallets, en este orden:
   1. ~~Nombres~~ **hecho** (`chain/pallet-mr-names`).
   2. ~~Relevos~~ **hecho** (`chain/pallet-mr-relays`, `mr-id`).
   3. ~~Ancho de banda~~ **hecho** (`chain/pallet-mr-bandwidth`), medido por el propio comité
      (B68–B74).
   4. ~~Runtime y nodo de desarrollo; el comité produce los bloques y cobra las comisiones~~ **hecho**, con
      consenso solo poscuántico (B87). Falta medir los pesos (*benchmarks*); la semilla de época ya sale del comité (B89).
   5. ~~La red lee de la cadena los relevos y los nombres, y paga por circuito~~ **hecho** (`chain/client`,
      orden `murimaru`), con proxy y panel para el navegador (B76, B77).
   6. ~~Reserva de Himemaru~~ **hecha** (B84). ~~Créditos anónimos desde Himemaru~~ **hecho** (bolsas, B91).
      Pruebas de recibos falsos. ~~Sondas~~ **hecho** (B68).
8. ~~Cliente de línea de comandos~~ **hecho** (`murimaru`), con explorador de bloques (B107). Falta el empaquetado.
9. Auditoría y revisión externa de `ml-kem` / `ml-dsa`.

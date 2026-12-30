# Origen del motor

Estos archivos son el motor en C de `xian-matrict`, de Xian Technology, tomados sin cambios de
<https://github.com/xian-technology/xian-contracting/tree/main/packages/xian-matrict/native>, commit
`ae0e2d33a6bb4b57bcfc35d83d0fa40bc39af1e6` (27-12-2026).

- El motor y sus adaptaciones: Xian Technology, licencia MIT (`licenses/Xian-MIT.txt`).
- `ref/`: implementación de referencia de MatRiCT+ (n50) de sus autores, licencia 0BSD
  (`licenses/MatRiCT-plus-0BSD.txt`), revisión `b24f3176d2db15ca55d91c8c9cbe1cef201c5d2d` de
  <https://gitlab.com/raykzhao/matrict_plus>.
- `portable/`: SHAKE (dominio público) y AES derivado de BearSSL (MIT), tomados de PQClean.

No se copiaron el envoltorio en Rust de Xian, su formato de registros ni el módulo wasm de billetera.
Para actualizar el motor: reemplazar estos archivos por los de un commit nuevo, anotarlo aquí y volver a
correr `cargo test -p mr-matrict`, cuya prueba de conformidad compara con el resultado fijado por Xian.

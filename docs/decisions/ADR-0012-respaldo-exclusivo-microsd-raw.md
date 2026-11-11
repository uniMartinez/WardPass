# ADR-0012: respaldo de cuentas exclusivamente en microSD RAW

- Fecha: 2026-10-26.
- Estado: aceptado.
- Cambio: FW-2026-10-26-01.

## Decision

Retirar del producto la creacion y restauracion de archivos de cuentas por CDC.
El unico respaldo ofrecido sera la sincronizacion explicita del area RAW de
microSD, con la restauracion existente para un equipo sin configurar.

## Alcance

Se retiran USB CIFRADO, el codigo USB de 12 digitos, el protocolo GCDC de
cuentas, BackupService/GCBK, su cliente Python y sus pruebas/opciones activas.
RESPALDAR abre directamente recovery_sd_backup_menu. El menu de sesion pasa
de siete a seis opciones; RESTAURAR MICROSD permanece en primer inicio.

Se conservan USB HID y el transporte CDC generico. Esto no agrega comandos
de diagnostico, lectura RAW o cuentas a CDC. No se cambian descriptores de
interfaces/endpoints, versiones USB, bibliotecas, pinouts o esquemas cifrados;
solo se actualiza la cadena descriptiva CDC a Diagnostico.

## Consecuencias

Los archivos GCBK antiguos no se importan en el nuevo producto. No se agrega
una migracion ni se borra o formatea memoria.

La retirada no corrige por si sola fallos GCM del respaldo RAW. Los
servicios y el formato RAW permanecen sin cambios.

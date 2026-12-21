#!/usr/bin/env python3
# List possible Spanish and Italian comments without editing the source tree.
import re
from pathlib import Path
import sys
import tokenize
C = re.compile(r'''(?P<raw>(?:u8|u|U|L)?R"(?P<delim>[^ ()\\\t\r\n]{0,16})\(.*?\)(?P=delim)")|(?P<str>"(?:\\.|[^"\\])*")|(?P<char>(?<![\w'])'(?:\\.|[^'\\\n])*')|(?P<comment>//(?:[^\r\n\\]|\\[^\r\n]|\\\r?\n)*|/\*.*?\*/)''', re.S)
words = set('''para del della delle degli dello nella nello nelle los las una gli alla allo antes dopo viene sono anche senza oppure perche quindi nessun ogni questo questa sempre cada desde hasta despues puede usar usamos cuando donde entonces bloque cadena sin tiempo actualizar ritorno restituisce seleziona aggiunge controlla calcola verifica inserire llamada chiamata nodo nodos altura aunque obtenemos simulamos basado inicializar guardar cargar agregar nuevo nueva ventana minado pruebas estado senza connessione valore valori ritorna iniziale nota massimo minimo precedenti leggere scrivere usato uso trova recupero ricevuto inviato esempio definito attivo disabilitato abilitato tambien memorizza stato controllo operazione blocco blocchi catena solo primero siguiente ancla logico promemoria rete tabella controlli recordatorio riceve messaggio calcolo vista tabelle variables parametri limpiar resetear desactivado generado evita cargamos comprueba cabecera cambiado mismos confirmaciones''' .split())
def paths():
 for root in ('src','test','contrib','ci','cmake','share'):
  for p in Path(root).rglob('*'):
   if p.is_file() and not p.is_symlink() and p.suffix in ('.cpp','.c','.cc','.h','.hpp','.mm','.m','.py','.sh','.cmake','.in','.pl','.js','.ts') and '/locale/' not in str(p) and not str(p).startswith(('src/secp256k1/','src/leveldb/','src/minisketch/','src/univalue/','src/crc32c/')):
    yield p
def candidates(text):
 n=0
 for m in C.finditer(text):
  if not m.group('comment'): continue
  for i,s in enumerate(m[0].splitlines()):
   if (set(re.findall(r'[a-zá-ü]+', s.lower())) & words or re.search('[áéíóúñ¿¡àèìòù]',s,re.I)) and not re.search(r'Copyright|http[s]?://|SPDX',s):
    yield text[:m.start()].count('\n')+i+1, s

# This is a review aid, not a language classifier. A hit can be English.
words.difference_update({'variables', 'prove', 'solo'})
words.update('''ruta fichero leyendo retorna seccion creado creacion recibido validado valida calculado asignar obtiene devuelven devuelve antiguo anterior locales registros posicion rango limite pasos borrado ajustar sincronizacion carica avvia spegne riga righe quando dove tutti tutte invece puntatore puntatori puo possibile almeno altrimenti numero blocchi finestra tempo catena aspettare salva salvare entra esce corrente memoria ritorna ritorno firma chiave inoltre subito manteniamo valore tempistica funzione funzioni prova ricava usato esegue eseguito interno prima confronto sostituisce definisce variabile recupera controllare impostare chiamare chiamato ingresado'''.split())
def matches(text):
 return bool(set(re.findall(r'[a-zá-ü]+',text.lower())) & words or re.search('[áéíóúñ¿¡àèìòù]',text,re.I))

def main():
 for p in paths():
  if p.suffix == '.py':
   with p.open('rb') as f:
    for t in tokenize.tokenize(f.readline):
     if t.type == tokenize.COMMENT and matches(t.string) and not re.search(r'Copyright|http[s]?://|SPDX',t.string):
      print(f'{p}:{t.start[0]}:{t.string.strip()}')
  elif p.suffix in {'.sh','.cmake'}:
   for n,line in enumerate(p.read_text(encoding='utf-8').splitlines(),1):
    if re.match(r'^\s*#(?!\!)',line) and matches(line) and not re.search(r'Copyright|http[s]?://|SPDX',line):
     print(f'{p}:{n}:{line.strip()}')
  elif p.suffix in {'.c','.cc','.cpp','.h','.hpp','.mm','.m','.ts','.js'}:
   for n,line in candidates(p.read_text(encoding='utf-8')):
    print(f'{p}:{n}:{line.strip()}')
if __name__ == '__main__':
 if not Path('src/kernel/chainparams.cpp').is_file():
  sys.exit('Run from the root of the Validator source tree.')
 main()

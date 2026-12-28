# CTF Write-ups

Este repositório reúne os write-ups dos desafios de CTF (Capture The Flag) que resolvi, com foco em exploração binária (pwn) e engenharia reversa.

## 📁 Estrutura do repositório

- **`Ctfs_feitas_ao_vivo/`** — desafios resolvidos durante competições de CTF em tempo real, enquanto o evento estava no ar.
- **`Desafios_pwn/`** — desafios de pwn resolvidos fora de competição, encontrados soltos na internet (plataformas de prática, repositórios públicos, etc.).

Cada subpasta contém o write-up do desafio e, quando aplicável, o script de exploração (exploit) usado para resolvê-lo.

## 🛠️ Ferramentas utilizadas

- `checksec` — levantamento das proteções do binário (RELRO, canary, NX, PIE)
- `Ghidra` — engenharia reversa e análise estática
- `GDB` — depuração e análise dinâmica
- `pwntools` — automação da exploração remota/local
- `ROPgadget` / `objdump` / `rabin2` — busca de gadgets e análise do binário

> Esta lista não é fixa: conforme o repositório cresce e novos desafios são resolvidos, novas ferramentas e técnicas tendem a aparecer aqui.

## 📝 Sobre os write-ups

Cada write-up segue, em geral, a mesma estrutura: reconhecimento inicial com `checksec`, análise estática/dinâmica do binário, identificação da vulnerabilidade, explicação do raciocínio por trás da exploração e o script final usado para capturar a flag.

## ⚠️ Aviso

Os desafios aqui resolvidos têm fins exclusivamente educacionais, voltados para o aprendizado de exploração de binários e segurança ofensiva.

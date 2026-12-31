# Candidato: reconciliação de pins por proveniência transacional

Este material documenta um caso real, sanitizado, no RIP. Uma integração registrada e concluída alterou legitimamente a fonte que um provedor de consulta documental mantinha pinada. O provedor recusou a leitura, como deve fazer diante de divergência. A correção foi revisar os hashes encadeados com base no manifesto registrado, no recibo não desfeito, na cópia de segurança e no hash atual; nenhum guard foi removido.

A consulta nativa revalidada observou oito estudos civis, 187 identidades de peças em metadados, oito referências Word estáticas, quatro contratos e três regras. O grafo e inventário permaneceram idênticos por SHA-256 antes/depois. A observação não comprova montagem, funcionamento físico, fabricação, execução de uma melhoria ou documentação funcional final.

## Regra candidata (sem instalação)

- O main confiável fornece um registro explícito da integração, com hash de manifesto e recibo, raiz canônica e arquivos permitidos.
- Exigir concordância única entre preimagem registrada, backup e hash esperado; exigir concordância entre pós-imagem registrada, recibo e hash atual.
- Recusar origem não registrada, alteração do manifesto/recibo, transação desfeita, caminho fora do escopo e divergência de hashes.
- Identificar `pin_stale_registered_transition`; não atualizar pins automaticamente, não autorizar executar código e não marcar entrega.
- Exigir revisão de origem e prova nativa read-only antes de promover a correção de pin.

O módulo puro e seu teste são candidatos separados da operação real. Execute `node test-pin-stale.cjs` no diretório. Foram aprovados 12 controles sintéticos, incluindo adulterações, rollback, duplicidade e escopos inválidos. Nenhum ID real de projeto, recibo, caminho privado ou banco é distribuído nesta branch. Não integrar nem executar em produção sem revisão.

import type { WebAddressWindow } from '@verax/shared';
import { ScanSearch } from 'lucide-react';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { AddressDetailSheet } from './address-detail-sheet';
import { addressKeyOf } from './address-key';

/**
 * "Analisar endereço": abre o detalhe de um endereço no balanceador (`AddressDetailSheet`) a partir de outra tela (a lista de
 * origens do mapa, o detalhe do alerta do balanceador). O IPv6 vai no /64, a forma das contagens. Nada para o que não é
 * endereço.
 */
export function AnalyzeAddressButton({
  ip,
  window = '24h',
}: {
  ip: string | null;
  window?: WebAddressWindow;
}) {
  const [open, setOpen] = useState(false);
  const address = ip === null ? null : addressKeyOf(ip);
  if (address === null) return null;
  return (
    <>
      <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
        <ScanSearch aria-hidden />
        Analisar endereço
      </Button>
      <AddressDetailSheet address={address} window={window} open={open} onOpenChange={setOpen} />
    </>
  );
}

/** A nota com uma casa, em português: "2,5". */
const decimal = new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 1, maximumFractionDigits: 1 });

export const formatScore = (value: number): string => decimal.format(value);

/** A diferença com o sinal: "+0,8", "−1,0" ou "0,0". */
export const formatDelta = (value: number): string =>
  value > 0 ? `+${decimal.format(value)}` : value < 0 ? `−${decimal.format(-value)}` : '0,0';

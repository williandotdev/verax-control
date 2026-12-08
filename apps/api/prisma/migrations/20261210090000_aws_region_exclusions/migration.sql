-- As regiões fora da leitura de uma conta AWS (a aba "Regiões" do painel, pedido do responsável de 08/12/2026;
-- `packages/shared/src/aws-regions.ts`): uma linha por conta e região que o cliente tirou da leitura. Enquanto a linha
-- existe, nenhuma fonte da região é lida nem descoberta, e o nó não chama a AWS nela; devolver a região apaga a linha.
-- Só acrescenta: nenhuma tabela ou coluna existente muda, e nenhuma linha é escrita.
--
-- A tabela tem `tenantId` (entra no escopo do cliente) e chave estrangeira composta com a conta: o banco recusa a linha
-- de um cliente na conta de outro, e a linha sai junto com a conta. A região segue o formato da do `AwsSource`, sem o
-- `global` (o que é da conta inteira não sai por região).

-- CreateTable
CREATE TABLE "AwsRegionExclusion" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "cloudAccountId" UUID NOT NULL,
    "region" VARCHAR(32) NOT NULL,
    "excludedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "excludedBy" VARCHAR(64) NOT NULL,

    CONSTRAINT "AwsRegionExclusion_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AwsRegionExclusion_tenantId_idx" ON "AwsRegionExclusion"("tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "AwsRegionExclusion_cloudAccountId_region_key" ON "AwsRegionExclusion"("cloudAccountId", "region");

-- AddForeignKey
ALTER TABLE "AwsRegionExclusion" ADD CONSTRAINT "AwsRegionExclusion_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AwsRegionExclusion" ADD CONSTRAINT "AwsRegionExclusion_cloudAccountId_tenantId_fkey" FOREIGN KEY ("cloudAccountId", "tenantId") REFERENCES "CloudAccount"("id", "tenantId") ON DELETE CASCADE ON UPDATE CASCADE;

-- A região: o formato da região da AWS, como na fonte (`AwsSource_region_check`), sem o `global`.
ALTER TABLE "AwsRegionExclusion" ADD CONSTRAINT "AwsRegionExclusion_region_check" CHECK (
  "region" ~ '^[a-z]{2}(-[a-z]{1,16}){1,2}-[0-9]$'
);

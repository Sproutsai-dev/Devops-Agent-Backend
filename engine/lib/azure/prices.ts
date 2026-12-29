/** Azure retail list prices, from the public price API. A price that did not come back is null, never a guess. */

type PriceItem = {
  armSkuName: string;
  productName: string;
  skuName: string;
  meterName: string;
  unitPrice: number;
  unitOfMeasure: string;
  type: string;
  tierMinimumUnits?: number;
  reservationTerm?: string;
};
export type VmPrice = { payg: number | null; ri1y: number | null };
export type DiskPrice = { month: number | null; per10kOps: number | null };

export function makePrices(currency: string, fetcher: typeof fetch = fetch) {
  const cache = new Map<string, Promise<PriceItem[] | null>>();
  let failed = 0;

  function query(filter: string): Promise<PriceItem[] | null> {
    const hit = cache.get(filter);
    if (hit) return hit;
    const work = (async () => {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          const url = `https://prices.azure.com/api/retail/prices?currencyCode='${encodeURIComponent(currency)}'&$filter=${encodeURIComponent(filter)}`;
          const res = await fetcher(url, { signal: AbortSignal.timeout(15000) });
          if (res.ok) return ((await res.json()) as { Items?: PriceItem[] }).Items || [];
        } catch {
          // Tried again below.
        }
        await new Promise((done) => setTimeout(done, 500 * (attempt + 1)));
      }
      failed += 1;
      return null;
    })();
    cache.set(filter, work);
    return work;
  }

  const quote = (value: string) => value.replace(/'/g, "''");
  const firstTier = (items: PriceItem[]) => items.filter((item) => item.type === "Consumption" && !item.tierMinimumUnits).sort((a, b) => a.unitPrice - b.unitPrice);

  return {
    failures: () => failed,
    /** Per hour pay as you go, and the whole one-year reservation. */
    async vm(size: string, region: string, windows: boolean): Promise<VmPrice> {
      const items = (await query(`serviceName eq 'Virtual Machines' and armRegionName eq '${quote(region)}' and armSkuName eq '${quote(size)}'`)) || [];
      const plain = items.filter((item) => !/spot|low priority/i.test(`${item.skuName} ${item.meterName}`) && !/cloud ?services|dedicated host/i.test(item.productName));
      const payg = plain.find((item) => item.type === "Consumption" && /windows/i.test(item.productName) === windows && /hour/i.test(item.unitOfMeasure));
      const ri = plain.find((item) => item.type === "Reservation" && item.reservationTerm === "1 Year");
      return { payg: payg?.unitPrice ?? null, ri1y: ri?.unitPrice ?? null };
    },
    /** A managed disk of one tier (P30, E30), a month, and 10,000 operations where they are billed. */
    async disk(tier: string, redundancy: string, region: string): Promise<DiskPrice> {
      const items = (await query(`serviceName eq 'Storage' and armRegionName eq '${quote(region)}' and skuName eq '${quote(`${tier} ${redundancy}`)}'`)) || [];
      const rows = firstTier(items).filter((item) => /managed disks?$/i.test(item.productName));
      const month = rows.find((item) => new RegExp(`^${tier} ${redundancy} Disk$`, "i").test(item.meterName) && /month/i.test(item.unitOfMeasure));
      const ops = rows.find((item) => /disk operations$/i.test(item.meterName) && /10K/i.test(item.unitOfMeasure));
      return { month: month?.unitPrice ?? null, per10kOps: ops?.unitPrice ?? null };
    },
    /** One GB for a month of block blob storage in a tier, at the first volume step. */
    async blobGb(tier: string, redundancy: string, region: string): Promise<number | null> {
      const items =
        (await query(
          `serviceName eq 'Storage' and armRegionName eq '${quote(region)}' and productName eq 'General Block Blob v2' and skuName eq '${quote(`${tier} ${redundancy}`)}'`,
        )) || [];
      return firstTier(items).find((item) => /data stored$/i.test(item.meterName) && /GB/i.test(item.unitOfMeasure))?.unitPrice ?? null;
    },
  };
}
export type Prices = ReturnType<typeof makePrices>;

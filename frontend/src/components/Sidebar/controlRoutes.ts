/** Keep route IDs stable for bookmarks, including the original batch one URL. */
export const controlRoutes = Array.from({ length: 16 }, (_, index) => {
  const batch = String(index + 1).padStart(2, '0');
  const first = String(index * 5 + 1).padStart(2, '0');
  const last = String(index * 5 + 5).padStart(2, '0');
  return {
    path: index === 0 ? '/production-control' : `/batch-${batch}-control`,
    label: `Batch ${batch} · F${first}–F${last}`,
  };
});

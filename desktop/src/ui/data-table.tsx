import { useId, useMemo, useState } from 'react';
import type { HTMLAttributes, ReactNode } from 'react';
import { Button } from './button.tsx';
import { Table, TableBody, TableCaption, TableCell, TableContainer, TableHead, TableHeader, TableRow } from './table.tsx';
import { cn } from './utils.ts';

export type SortDirection = 'asc' | 'desc';

export interface DataTableSort {
  columnId: string;
  direction: SortDirection;
}

export interface DataTableFilterOption {
  label: ReactNode;
  value: string;
}

export interface DataTableFilter<T> {
  id: string;
  label: string;
  options: readonly DataTableFilterOption[];
  getValue: (row: T) => string;
  allLabel?: string;
}

export interface DataTableColumnFilter<T> {
  label?: string;
  options: readonly DataTableFilterOption[];
  getValue?: (row: T) => string;
  allLabel?: string;
}

export interface DataTableColumn<T> {
  id?: string;
  /** Alias for id, useful when rows are plain records. */
  key?: string;
  /** Alias for key; the value is read from this row property by default. */
  accessorKey?: string;
  header?: ReactNode;
  /** Alias for header. */
  label?: ReactNode;
  /** Cell content. When omitted, the accessor/key value is rendered. */
  cell?: (row: T, index: number) => ReactNode;
  /** Alias for cell. */
  render?: (row: T, index: number) => ReactNode;
  /** Value used for sorting and default search/cell rendering. */
  accessor?: (row: T) => unknown;
  sortable?: boolean;
  searchable?: boolean;
  align?: 'left' | 'center' | 'right';
  className?: string;
  headerClassName?: string;
  filter?: DataTableColumnFilter<T>;
  /** Shorthand for filter.options. */
  filterOptions?: readonly DataTableFilterOption[];
  /** Shorthand for filter.getValue. */
  getFilterValue?: (row: T) => string;
}

export interface DataTableRowAction<T> {
  id?: string;
  label: string;
  onSelect?: (row: T) => void;
  /** Alias for onSelect. */
  onClick?: (row: T) => void;
  icon?: ReactNode;
  disabled?: boolean | ((row: T) => boolean);
  variant?: 'default' | 'destructive';
}

type NormalisedDataTableColumn<T> = DataTableColumn<T> & { id: string; header: ReactNode };

export interface DataTableProps<T> extends Omit<HTMLAttributes<HTMLDivElement>, 'children'> {
  data?: readonly T[];
  /** Alias for data. */
  rows?: readonly T[];
  columns: readonly DataTableColumn<T>[];
  getRowId?: (row: T, index: number) => string;
  getRowLabel?: (row: T, index: number) => string;
  getSearchText?: (row: T) => string;
  rowActions?: readonly DataTableRowAction<T>[] | ((row: T, index: number) => readonly DataTableRowAction<T>[]);
  rowActionsHeader?: ReactNode;
  searchable?: boolean;
  searchPlaceholder?: string;
  filters?: readonly DataTableFilter<T>[];
  pageSize?: number;
  pageSizeOptions?: readonly number[];
  defaultSort?: DataTableSort;
  caption?: ReactNode;
  captionVisible?: boolean;
  ariaLabel?: string;
  toolbar?: ReactNode;
  emptyState?: ReactNode;
  emptyTitle?: string;
  emptyDescription?: string;
  noResultsTitle?: string;
  noResultsDescription?: string;
  onRowClick?: (row: T, index: number) => void;
  rowClassName?: (row: T, index: number) => string | undefined;
}

function readCell<T>(row: T, column: DataTableColumn<T>): unknown {
  if (column.accessor) return column.accessor(row);
  const key = column.accessorKey ?? column.key ?? column.id;
  if (key && typeof row === 'object' && row !== null && key in row) {
    return (row as Record<string, unknown>)[key];
  }
  return undefined;
}

function cellText(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'boolean') return String(value);
  return '';
}

function defaultCell<T>(row: T, column: DataTableColumn<T>): ReactNode {
  const value = readCell(row, column);
  if (value === null || value === undefined) return null;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'bigint') return String(value);
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'object' && 'toString' in value && value.toString !== Object.prototype.toString) {
    return String(value);
  }
  return null;
}

function compareValues(left: unknown, right: unknown): number {
  if (left === null || left === undefined) return right === null || right === undefined ? 0 : -1;
  if (right === null || right === undefined) return 1;
  if (typeof left === 'number' && typeof right === 'number') return left - right;
  if (left instanceof Date && right instanceof Date) return left.valueOf() - right.valueOf();
  return String(left).localeCompare(String(right), undefined, { numeric: true, sensitivity: 'base' });
}

function filterDefinitions<T>(
  columns: readonly DataTableColumn<T>[],
  filters: readonly DataTableFilter<T>[] | undefined,
): DataTableFilter<T>[] {
  const definitions: DataTableFilter<T>[] = [];
  for (const column of columns) {
    if (!column.filter) continue;
    definitions.push({
      id: `column:${column.id ?? column.key ?? column.accessorKey ?? column.filter.label ?? 'filter'}`,
      label: column.filter.label ?? (typeof column.header === 'string' ? column.header : column.id ?? column.key ?? 'Filter'),
      options: column.filter.options,
      allLabel: column.filter.allLabel,
      getValue: column.filter.getValue ?? ((row) => cellText(readCell(row, column))),
    });
  }
  for (const filter of filters ?? []) definitions.push(filter);
  return definitions;
}

function pageItems(pageCount: number, current: number): (number | 'ellipsis-start' | 'ellipsis-end')[] {
  if (pageCount <= 7) return Array.from({ length: pageCount }, (_, index) => index + 1);
  const items: (number | 'ellipsis-start' | 'ellipsis-end')[] = [1];
  if (current > 4) items.push('ellipsis-start');
  const start = Math.max(2, current - 1);
  const end = Math.min(pageCount - 1, current + 1);
  for (let page = start; page <= end; page += 1) items.push(page);
  if (current < pageCount - 3) items.push('ellipsis-end');
  items.push(pageCount);
  return items;
}

function rowLabel<T>(row: T, columns: readonly DataTableColumn<T>[], index: number): string {
  const first = columns[0];
  if (first) {
    const value = readCell(row, first);
    if (value !== null && value !== undefined && value !== '') return String(value);
  }
  return `Row ${index + 1}`;
}

/**
 * Dependency-free data table with sorting, free text search, faceted filters,
 * pagination and per-row actions. Column accessors are used for sorting and
 * search; `cell` controls presentation.
 */
export function DataTable<T>({
  data: dataProp,
  rows: rowsProp,
  columns,
  getRowId,
  getRowLabel,
  getSearchText,
  rowActions,
  rowActionsHeader = 'Actions',
  searchable = true,
  searchPlaceholder = 'Search…',
  filters,
  pageSize,
  pageSizeOptions,
  defaultSort,
  caption,
  captionVisible = false,
  ariaLabel,
  toolbar,
  emptyState,
  emptyTitle = 'No data',
  emptyDescription = 'There are no rows to display.',
  noResultsTitle = 'No matching rows',
  noResultsDescription = 'Adjust your search or filters and try again.',
  onRowClick,
  rowClassName,
  className,
  ...props
}: DataTableProps<T>) {
  const baseId = useId();
  const [search, setSearch] = useState('');
  const [filterValues, setFilterValues] = useState<Record<string, string>>({});
  const [sort, setSort] = useState<DataTableSort | null>(defaultSort ?? null);
  const [page, setPage] = useState(1);
  const [currentPageSize, setCurrentPageSize] = useState<number>(() => {
    const initial = pageSize ?? pageSizeOptions?.[0] ?? 10;
    return Number.isFinite(initial) && initial >= 1 ? Math.floor(initial) : 10;
  });

  const data = dataProp ?? rowsProp ?? [];
  const normalisedColumns = useMemo<NormalisedDataTableColumn<T>[]>(
    () =>
      columns.map((column, index) => ({
        ...column,
        id: column.id ?? column.key ?? column.accessorKey ?? `column-${index}`,
        header: column.header ?? column.label ?? column.id ?? column.key ?? `Column ${index + 1}`,
        cell: column.cell ?? column.render,
        filter:
          column.filter ??
          (column.filterOptions
            ? { options: column.filterOptions, getValue: column.getFilterValue }
            : undefined),
      })),
    [columns],
  );
  const definitions = useMemo(
    () => filterDefinitions(normalisedColumns, filters),
    [filters, normalisedColumns],
  );

  const processed = useMemo(() => {
    const query = search.trim().toLocaleLowerCase();
    const filtered = data.filter((row) => {
      if (query) {
        const haystack = getSearchText
          ? getSearchText(row)
          : normalisedColumns
              .filter((column) => column.searchable !== false)
              .map((column) => cellText(readCell(row, column)))
              .join(' ');
        if (!haystack.toLocaleLowerCase().includes(query)) return false;
      }
      for (const filter of definitions) {
        const selected = filterValues[filter.id] ?? '';
        if (selected !== '' && filter.getValue(row) !== selected) return false;
      }
      return true;
    });

    if (!sort) return filtered;
    const column = normalisedColumns.find((candidate) => candidate.id === sort.columnId);
    if (!column) return filtered;
    const sorted = [...filtered].sort((left, right) => {
      const direction = sort.direction === 'asc' ? 1 : -1;
      return compareValues(readCell(left, column), readCell(right, column)) * direction;
    });
    return sorted;
  }, [data, definitions, filterValues, getSearchText, normalisedColumns, search, sort]);

  const pageCount = Math.max(1, Math.ceil(processed.length / currentPageSize));
  const safePage = Math.min(Math.max(page, 1), pageCount);
  const startIndex = processed.length === 0 ? 0 : (safePage - 1) * currentPageSize;
  const endIndex = Math.min(startIndex + currentPageSize, processed.length);
  const visibleRows = processed.slice(startIndex, endIndex);
  const hasRowActions =
    rowActions !== undefined && (Array.isArray(rowActions) ? rowActions.length > 0 : true);
  const columnCount = normalisedColumns.length + (hasRowActions ? 1 : 0);
  const normalisedPageSizes = pageSizeOptions
    ?.filter((size) => Number.isFinite(size) && size >= 1)
    .map((size) => Math.floor(size));
  const pageSizeChoices =
    normalisedPageSizes && !normalisedPageSizes.includes(currentPageSize)
      ? [...normalisedPageSizes, currentPageSize].sort((left, right) => left - right)
      : normalisedPageSizes;
  const { 'aria-label': ariaLabelAttribute, ...containerProps } = props;

  const toggleSort = (columnId: string) => {
    setSort((current) =>
      current?.columnId === columnId
        ? { columnId, direction: current.direction === 'asc' ? 'desc' : 'asc' }
        : { columnId, direction: 'asc' },
    );
    setPage(1);
  };

  const changePage = (next: number) => setPage(Math.min(Math.max(next, 1), pageCount));

  return (
    <div className={cn('ui-data-table', className)} {...containerProps}>
      {(searchable || definitions.length > 0 || toolbar) && (
        <div className="ui-data-table__toolbar">
          {searchable && (
            <div className="ui-data-table__search">
              <label className="ui-sr-only" htmlFor={`${baseId}-search`}>
                Search table
              </label>
              <input
                id={`${baseId}-search`}
                className="ui-input ui-data-table__search-input"
                type="search"
                autoComplete="off"
                value={search}
                placeholder={searchPlaceholder}
                aria-label="Search table"
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(1);
                }}
              />
            </div>
          )}
          {definitions.map((filter) => (
            <div role="group" aria-label={filter.label} className="ui-data-table__filter-pills" key={filter.id}>
              <span className="ui-data-table__filter-label">{filter.label}</span>
              {[{ value: '', label: filter.allLabel ?? 'All' }, ...filter.options].map((option) => (
                <button
                  key={option.value}
                  type="button"
                  aria-pressed={(filterValues[filter.id] ?? '') === option.value}
                  onClick={() => {
                    setFilterValues((current) => ({ ...current, [filter.id]: option.value }));
                    setPage(1);
                  }}
                >
                  {option.label}
                </button>
              ))}
            </div>
          ))}
          {toolbar && <div className="ui-data-table__toolbar-extra">{toolbar}</div>}
        </div>
      )}

      <TableContainer>
        <Table aria-label={ariaLabel ?? ariaLabelAttribute ?? (caption ? undefined : 'Data table')}>
          {caption && (
            <TableCaption className={captionVisible ? undefined : 'ui-sr-only'}>{caption}</TableCaption>
          )}
          <TableHeader>
            <TableRow>
              {normalisedColumns.map((column) => {
                const sortable = column.sortable !== false;
                const activeSort = sort?.columnId === column.id ? sort.direction : null;
                const ariaSort = activeSort === 'asc' ? 'ascending' : activeSort === 'desc' ? 'descending' : 'none';
                return (
                  <TableHead
                    key={column.id}
                    scope="col"
                    aria-sort={sortable ? ariaSort : undefined}
                    data-align={column.align ?? 'left'}
                    className={cn('ui-data-table__head', column.headerClassName)}
                  >
                    {sortable ? (
                      <button
                        type="button"
                        className="ui-data-table__sort"
                        onClick={() => toggleSort(column.id)}
                      >
                        <span>{column.header}</span>
                        <span className="ui-data-table__sort-icon" aria-hidden="true">
                          {activeSort === 'asc' ? '↑' : activeSort === 'desc' ? '↓' : '↕'}
                        </span>
                      </button>
                    ) : (
                      column.header
                    )}
                  </TableHead>
                );
              })}
              {hasRowActions && (
                <TableHead scope="col" className="ui-data-table__actions-head">
                  {rowActionsHeader}
                </TableHead>
              )}
            </TableRow>
          </TableHeader>
          <TableBody>
            {visibleRows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={Math.max(columnCount, 1)} className="ui-data-table__empty-cell">
                  {emptyState ?? (
                    <div className="ui-data-table__empty" role="status">
                      <strong>{data.length === 0 ? emptyTitle : noResultsTitle}</strong>
                      <p>{data.length === 0 ? emptyDescription : noResultsDescription}</p>
                    </div>
                  )}
                </TableCell>
              </TableRow>
            ) : (
              visibleRows.map((row, rowIndex) => {
                const absoluteIndex = startIndex + rowIndex;
                const id = getRowId?.(row, absoluteIndex) ?? String(absoluteIndex);
                const label = getRowLabel?.(row, absoluteIndex) ?? rowLabel(row, normalisedColumns, absoluteIndex);
                const actions =
                  typeof rowActions === 'function' ? rowActions(row, absoluteIndex) : rowActions ?? [];
                const clickable = onRowClick !== undefined;
                return (
                  <TableRow
                    key={id}
                    className={cn(
                      clickable && 'ui-data-table__row--clickable',
                      rowClassName?.(row, absoluteIndex),
                    )}
                    tabIndex={clickable ? 0 : undefined}
                    onClick={clickable ? () => onRowClick(row, absoluteIndex) : undefined}
                    onKeyDown={
                      clickable
                        ? (event) => {
                            if (event.target === event.currentTarget && (event.key === 'Enter' || event.key === ' ')) {
                              event.preventDefault();
                              onRowClick(row, absoluteIndex);
                            }
                          }
                        : undefined
                    }
                  >
                    {normalisedColumns.map((column) => (
                      <TableCell
                        key={column.id}
                        data-align={column.align ?? 'left'}
                        className={cn('ui-data-table__cell', column.className)}
                      >
                        {column.cell ? column.cell(row, absoluteIndex) : defaultCell(row, column)}
                      </TableCell>
                    ))}
                    {hasRowActions && (
                      <TableCell className="ui-data-table__actions">
                        <div className="ui-data-table__row-actions">
                          {actions.map((action, actionIndex) => {
                            const disabled =
                              typeof action.disabled === 'function' ? action.disabled(row) : action.disabled;
                            return (
                              <Button
                                key={action.id ?? `${action.label}-${actionIndex}`}
                                type="button"
                                variant={action.variant === 'destructive' ? 'destructive' : 'ghost'}
                                size="sm"
                                className="ui-data-table__row-action"
                                disabled={disabled}
                                aria-label={`${action.label}: ${label}`}
                                onClick={(event) => {
                                  event.stopPropagation();
                                  (action.onSelect ?? action.onClick)?.(row);
                                }}
                              >
                                {action.icon}
                                {action.icon ? <span className="ui-sr-only">{action.label}</span> : action.label}
                              </Button>
                            );
                          })}
                        </div>
                      </TableCell>
                    )}
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
      </TableContainer>

      <div className="ui-data-table__footer">
        <p className="ui-data-table__summary" aria-live="polite">
          {processed.length === 0
            ? 'No rows'
            : `Showing ${startIndex + 1}–${endIndex} of ${processed.length} · Page ${safePage} of ${pageCount}`}
        </p>
        {pageSizeChoices && pageSizeChoices.length > 0 && (
          <label className="ui-data-table__page-size">
            <span>Rows per page</span>
            <select
              className="ui-select"
              value={currentPageSize}
              onChange={(event) => {
                const nextSize = Number(event.target.value);
                if (Number.isFinite(nextSize) && nextSize >= 1) {
                  setCurrentPageSize(Math.floor(nextSize));
                  setPage(1);
                }
              }}
            >
              {pageSizeChoices.map((size) => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </select>
          </label>
        )}
        <nav className="ui-data-table__pagination" aria-label="Pagination">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={safePage <= 1}
            aria-label="Previous page"
            onClick={() => changePage(safePage - 1)}
          >
            Previous
          </Button>
          <div className="ui-data-table__pages">
            {pageItems(pageCount, safePage).map((item) =>
              typeof item === 'number' ? (
                <Button
                  key={item}
                  type="button"
                  variant={item === safePage ? 'default' : 'ghost'}
                  size="sm"
                  className="ui-data-table__page"
                  aria-label={`Go to page ${item}`}
                  aria-current={item === safePage ? 'page' : undefined}
                  onClick={() => changePage(item)}
                >
                  {item}
                </Button>
              ) : (
                <span key={item} className="ui-data-table__ellipsis" aria-hidden="true">
                  …
                </span>
              ),
            )}
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={safePage >= pageCount}
            aria-label="Next page"
            onClick={() => changePage(safePage + 1)}
          >
            Next
          </Button>
        </nav>
      </div>
    </div>
  );
}

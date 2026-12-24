import { Body, Controller, Delete, Get, Param, Query, Req, UseGuards, ParseIntPipe } from '@nestjs/common';
import { AuthGuard } from './auth.guard';
import { OrdersService } from './orders.service';

@Controller('orders')
@UseGuards(AuthGuard)
export class OrdersController {
  constructor(private readonly orders: OrdersService) {}

  @Get('search')
  search(@Query('q') q: string) {
    return this.orders.search(q);
  }

  @Get('search-safe')
  searchSafe(@Query('q') q: string) {
    return this.orders.searchSafe(q);
  }

  @Get('sorted')
  sorted(@Query('by') by: string) {
    return this.orders.sorted(by);
  }

  @Get('sorted-safe')
  sortedSafe(@Query('by') by: string) {
    return this.orders.sortedSafe(by);
  }

  @Get(':id')
  one(@Param('id') id: string) {
    return this.orders.findAny(id);
  }

  @Get(':id/mine')
  mine(@Param('id') id: string, @Req() req: any) {
    return this.orders.findOwned(id, req.user.id);
  }

  @Get('page/:n')
  page(@Param('n', ParseIntPipe) n: number) {
    return this.orders.page(n);
  }
}

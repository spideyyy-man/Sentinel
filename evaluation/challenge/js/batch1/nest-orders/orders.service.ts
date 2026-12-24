import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Order } from './order.entity';

const SORTABLE = ['created_at', 'total', 'status'];

@Injectable()
export class OrdersService {
  constructor(@InjectRepository(Order) private repo: Repository<Order>) {}

  private like(term: string) {
    return "'%" + term.trim() + "%'";
  }

  search(term: string) {
    return this.repo.query('SELECT * FROM orders WHERE note LIKE ' + this.like(term));
  }

  searchSafe(term: string) {
    return this.repo.query('SELECT * FROM orders WHERE note LIKE $1', [`%${term}%`]);
  }

  sorted(column: string) {
    return this.repo.createQueryBuilder('o').orderBy(`o.${column}`).getMany();
  }

  sortedSafe(column: string) {
    const col = SORTABLE.includes(column) ? column : 'created_at';
    return this.repo.createQueryBuilder('o').orderBy(`o.${col}`).getMany();
  }

  findAny(id: string) {
    return this.repo.findOne({ where: { id } });
  }

  findOwned(id: string, userId: string) {
    return this.repo.findOne({ where: { id, ownerId: userId } });
  }

  page(n: number) {
    return this.repo.query(`SELECT * FROM orders LIMIT 20 OFFSET ${n * 20}`);
  }
}

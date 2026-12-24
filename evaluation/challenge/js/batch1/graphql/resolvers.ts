import { ProductRepo } from './repo';
import { Message } from './models';

const repo = new ProductRepo();

export const resolvers = {
  Query: {
    product: async (_: unknown, { name }: { name: string }) => (await repo.byName(name)).rows[0],
    productSafe: async (_: unknown, { name }: { name: string }) => (await repo.byNameBound(name)).rows[0],
    products: async (_: unknown, args: { ids: string[] }) => (await repo.byIds(args.ids)).rows,
    productsSafe: async (_: unknown, args: { ids: string[] }) => (await repo.byIdsBound(args.ids)).rows,
    message: async (_: unknown, { id }: { id: string }, context: any) => Message.findById(id),
    myMessage: async (_: unknown, { id }: { id: string }, context: any) => Message.findOne({ _id: id, owner: context.user.id }),
  },
};

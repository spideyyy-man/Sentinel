import { Controller, Delete, Param, Post, Body, UseGuards } from '@nestjs/common';
import { AuthGuard } from './auth.guard';
import { UsersService } from './users.service';

@Controller('admin')
export class AdminController {
  constructor(private readonly users: UsersService) {}

  @Delete('users/:id')
  remove(@Param('id') id: string) {
    return this.users.delete(id);
  }

  @UseGuards(AuthGuard)
  @Delete('sessions/:id')
  endSession(@Param('id') id: string) {
    return this.users.endSession(id);
  }

  @Post('users/:id/role')
  setRole(@Param('id') id: string, @Body('role') role: string) {
    return this.users.setRole(id, role);
  }
}

--  Linux x86_64 struct epoll_event layout (__attribute__((packed)), 12 bytes).
package POSIX_Epoll_Layout is
   pragma Pure;
   Data_Offset : constant := 4;
   Event_Bytes : constant := 12;
   Event_Align : constant := 4;
end POSIX_Epoll_Layout;

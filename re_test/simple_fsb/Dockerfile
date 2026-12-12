
FROM ubuntu:24.04@sha256:1e622c5f073b4f6bfad6632f2616c7f59ef256e96fe78bf6a595d1dc4376ac02

ENV user=chall
ENV chall_port=31337

RUN apt-get update && apt-get install -y \
    socat \
    adduser \
    gdb \
    gdbserver \
    gcc \
    g++

RUN adduser $user -u 1337

ADD ./deploy/$user /home/$user/$user
ADD ./deploy/flag /home/$user/flag

RUN chown root:$user /home/$user/$user
RUN chmod 755 /home/$user/$user

WORKDIR /home/$user
USER $user

EXPOSE 31337

CMD ["sh", "-c", "exec socat TCP-LISTEN:$chall_port,reuseaddr,fork EXEC:/home/$user/$user"]
